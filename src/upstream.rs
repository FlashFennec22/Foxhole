use crate::config::UpstreamConfig;
use anyhow::{anyhow, bail, Result};
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use std::{
    net::SocketAddr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, time::timeout};
use tracing::{debug, info, warn};

/// How long a DoH server that keeps failing is skipped before being tried again.
const DOWN_FOR_MS: u64 = 30_000;
/// Consecutive failed queries before a DoH server is skipped. A single dropped packet or slow
/// reply shouldn't push all traffic off the preferred server.
const FAILS_BEFORE_DOWN: u32 = 3;

struct Server {
    url: String,
    /// Milliseconds since `Upstream::start` until which this server is considered down.
    down_until: AtomicU64,
    /// Failed queries since this server last answered. Only a success resets it, so a server
    /// that fails again after its skip window is skipped again straight away.
    fails: AtomicU32,
}

/// An upstream reply, and whether it came over DoH (encrypted, from a server we authenticated) or
/// over the plain-UDP fallback, which anyone on the network path can read and forge.
pub struct Answer {
    pub wire: Vec<u8>,
    pub encrypted: bool,
}

/// Forwards raw DNS packets upstream: DoH servers in order (skipping ones that failed
/// `FAILS_BEFORE_DOWN` times in a row), then plain UDP as a last resort.
pub struct Upstream {
    client: reqwest::Client,
    servers: Vec<Server>,
    fallback: Vec<SocketAddr>,
    timeout: Duration,
    start: Instant,
}

impl Upstream {
    pub fn new(cfg: &UpstreamConfig) -> Result<Self> {
        let mut b = reqwest::Client::builder()
            .pool_idle_timeout(Duration::from_secs(60))
            .user_agent(concat!("foxhole/", env!("CARGO_PKG_VERSION")));
        for s in &cfg.doh {
            if !s.ips.is_empty() {
                // Pin each DoH hostname: our own resolver must never be needed to reach upstream.
                let addrs: Vec<SocketAddr> = s.ips.iter().map(|ip| SocketAddr::new(*ip, 443)).collect();
                b = b.resolve_to_addrs(&s.host, &addrs);
            }
        }
        Ok(Self {
            client: b.build()?,
            servers: cfg.doh.iter().map(|s| Server { url: s.url.clone(), down_until: AtomicU64::new(0), fails: AtomicU32::new(0) }).collect(),
            fallback: cfg.fallback.clone(),
            timeout: Duration::from_millis(cfg.timeout_ms.max(200)),
            start: Instant::now(),
        })
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    pub async fn resolve(&self, packet: &[u8]) -> Result<Answer> {
        for s in &self.servers {
            if s.down_until.load(Relaxed) > self.now_ms() {
                continue; // recently failed: don't make every query wait on it again
            }
            match self.doh(&s.url, packet).await {
                Ok(r) => {
                    s.fails.store(0, Relaxed);
                    // Back in service after being marked down?
                    if s.down_until.swap(0, Relaxed) != 0 {
                        info!(server = %s.url, "DoH server recovered");
                    }
                    return Ok(Answer { wire: r, encrypted: true });
                }
                Err(e) => {
                    // This query still moves on to the next server; the server itself is only
                    // skipped for later queries once it has failed several times in a row.
                    let fails = s.fails.fetch_add(1, Relaxed) + 1;
                    if fails < FAILS_BEFORE_DOWN {
                        debug!(server = %s.url, error = %e, fails, "DoH query failed");
                        continue;
                    }
                    let now = self.now_ms();
                    let prev = s.down_until.swap(now + DOWN_FOR_MS, Relaxed);
                    if prev <= now {
                        warn!(server = %s.url, error = %e, fails, "DoH server failed repeatedly; skipping it for 30s");
                    }
                }
            }
        }
        debug!("no DoH server available, using plain UDP fallback");
        let wire = self.udp(packet).await?;
        Ok(Answer { wire, encrypted: false })
    }

    async fn doh(&self, url: &str, packet: &[u8]) -> Result<Vec<u8>> {
        let resp = self
            .client
            .post(url)
            .timeout(self.timeout)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .body(packet.to_vec())
            .send()
            .await?
            .error_for_status()?;
        let bytes = resp.bytes().await?;
        if bytes.len() < 12 {
            bail!("short DoH response");
        }
        Ok(bytes.to_vec())
    }

    async fn udp(&self, packet: &[u8]) -> Result<Vec<u8>> {
        for server in &self.fallback {
            let attempt = async {
                let sock = UdpSocket::bind("0.0.0.0:0").await?;
                sock.send_to(packet, server).await?;
                let mut buf = vec![0u8; 4096];
                let (n, _) = timeout(self.timeout, sock.recv_from(&mut buf)).await??;
                buf.truncate(n);
                Ok::<_, anyhow::Error>(buf)
            };
            if let Ok(r) = attempt.await {
                return Ok(r);
            }
        }
        Err(anyhow!("all upstreams failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DohServer, UpstreamConfig};
    use std::sync::{atomic::AtomicBool, Arc};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    const QUERY: [u8; 12] = [0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];

    /// Minimal DoH stand-in: echoes the query back, or answers HTTP 500 while `fail` is set.
    async fn doh_server(fail: Arc<AtomicBool>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let fail = fail.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    // Read headers plus the 12-byte body before answering.
                    loop {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&buf[..n]);
                        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            if req.len() >= i + 4 + QUERY.len() {
                                break;
                            }
                        }
                    }
                    let resp = if fail.load(Relaxed) {
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    } else {
                        let mut r = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            QUERY.len()
                        )
                        .into_bytes();
                        r.extend_from_slice(&QUERY);
                        r
                    };
                    let _ = sock.write_all(&resp).await;
                });
            }
        });
        format!("http://{addr}/dns-query")
    }

    fn upstream(urls: &[String]) -> Upstream {
        upstream_with_fallback(urls, &[])
    }

    fn upstream_with_fallback(urls: &[String], fallback: &[SocketAddr]) -> Upstream {
        let cfg = UpstreamConfig {
            timeout_ms: 1000,
            fallback: fallback.to_vec(),
            doh: urls
                .iter()
                .map(|u| DohServer { url: u.clone(), host: "127.0.0.1".into(), ips: vec![] })
                .collect(),
        };
        Upstream::new(&cfg).unwrap()
    }

    #[tokio::test]
    async fn server_is_skipped_only_after_three_failures() {
        let primary_fail = Arc::new(AtomicBool::new(true));
        let primary = doh_server(primary_fail.clone()).await;
        let backup = doh_server(Arc::new(AtomicBool::new(false))).await;
        let up = upstream(&[primary, backup]);

        for _ in 1..FAILS_BEFORE_DOWN {
            // Each failed query is still answered by the backup...
            assert_eq!(up.resolve(&QUERY).await.unwrap().wire, QUERY);
            // ...but the primary stays in rotation.
            assert_eq!(up.servers[0].down_until.load(Relaxed), 0);
        }
        assert_eq!(up.resolve(&QUERY).await.unwrap().wire, QUERY);
        assert!(up.servers[0].down_until.load(Relaxed) > up.now_ms(), "third failure marks it down");
        assert_eq!(up.servers[1].fails.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn success_resets_the_failure_count() {
        let fail = Arc::new(AtomicBool::new(true));
        let primary = doh_server(fail.clone()).await;
        let backup = doh_server(Arc::new(AtomicBool::new(false))).await;
        let up = upstream(&[primary, backup]);

        for _ in 1..FAILS_BEFORE_DOWN {
            up.resolve(&QUERY).await.unwrap();
        }
        fail.store(false, Relaxed);
        up.resolve(&QUERY).await.unwrap();
        assert_eq!(up.servers[0].fails.load(Relaxed), 0);

        // Failures are counted afresh, so one more doesn't take it down.
        fail.store(true, Relaxed);
        up.resolve(&QUERY).await.unwrap();
        assert_eq!(up.servers[0].down_until.load(Relaxed), 0);
    }

    /// Plain-DNS stand-in: echoes each query back.
    async fn udp_server() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn answers_say_whether_they_came_over_doh() {
        let fail = Arc::new(AtomicBool::new(false));
        let doh = doh_server(fail.clone()).await;
        let up = upstream_with_fallback(&[doh], &[udp_server().await]);

        assert!(up.resolve(&QUERY).await.unwrap().encrypted);

        // With the only DoH server failing, the answer comes from the plain-UDP fallback.
        fail.store(true, Relaxed);
        let a = up.resolve(&QUERY).await.unwrap();
        assert_eq!(a.wire, QUERY);
        assert!(!a.encrypted, "came from the plain-UDP fallback");
    }
}
