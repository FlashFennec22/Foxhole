use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use tracing::info;

pub const APP_NAME: &str = "Foxhole";

/// %ProgramData%\Foxhole (service runs as LocalSystem, so use a machine-wide location).
pub fn data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join(APP_NAME)
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(format!("./{}-data", APP_NAME.to_ascii_lowercase()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// How often to re-download blocklists.
    pub update_interval_hours: u64,
    pub lists: Vec<ListSource>,
    pub upstream: UpstreamConfig,
    /// Domains (and their subdomains) that are never blocked.
    pub allow: Vec<String>,
    /// Extra domains (and their subdomains) to always block.
    pub block: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListSource {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamConfig {
    /// Per-attempt timeout for each upstream, in milliseconds.
    pub timeout_ms: u64,
    /// DNS-over-HTTPS servers, tried in order. A server that fails 3 queries in a row is skipped
    /// for 30 s unless no other server answers. Lookups never fall back to unencrypted DNS.
    pub doh: Vec<DohServer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DohServer {
    pub url: String,
    /// Hostname in `url`; pinned to `ips` so we never need DNS to reach DNS.
    pub host: String,
    pub ips: Vec<IpAddr>,
}

fn yes() -> bool {
    true
}

impl Default for Config {
    fn default() -> Self {
        Self {
            update_interval_hours: 24,
            lists: vec![ListSource {
                name: "hagezi-pro-plus".into(),
                url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt".into(),
                mirrors: vec![
                    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt".into(),
                ],
                enabled: true,
            }],
            upstream: UpstreamConfig::default(),
            allow: vec![],
            block: vec![],
        }
    }
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 1500,
            doh: vec![
                // Cloudflare for Families "Security": filters known malware/phishing domains.
                DohServer {
                    url: "https://security.cloudflare-dns.com/dns-query".into(),
                    host: "security.cloudflare-dns.com".into(),
                    ips: vec!["1.1.1.2".parse().unwrap(), "1.0.0.2".parse().unwrap()],
                },
                DohServer {
                    url: "https://dns.quad9.net/dns-query".into(),
                    host: "dns.quad9.net".into(),
                    ips: vec!["9.9.9.9".parse().unwrap(), "149.112.112.112".parse().unwrap()],
                },
                // Also filters ads and trackers, with its own lists.
                DohServer {
                    url: "https://dnsbunker.org/dns-query".into(),
                    host: "dnsbunker.org".into(),
                    ips: vec!["185.250.250.61".parse().unwrap()],
                },
            ],
        }
    }
}

impl Config {
    pub fn path() -> PathBuf {
        data_dir().join("config.toml")
    }

    fn parse(text: &str) -> Result<Self> {
        let mut cfg: Self = toml::from_str(text)?;
        // Configs written up to 0.1.11 have `upstream.fallback` (plain DNS, now ignored) and list
        // the DoH servers of the time. Bring those up to date unless the user chose their own.
        let raw: toml::Table = toml::from_str(text)?;
        let old = raw.get("upstream").and_then(|u| u.get("fallback")).is_some();
        let urls: Vec<_> = cfg.upstream.doh.iter().map(|s| s.url.as_str()).collect();
        let old_defaults = ["https://security.cloudflare-dns.com/dns-query", "https://dns.quad9.net/dns-query"];
        // With no DoH servers an old config relied on plain DNS alone, and nothing would resolve.
        if old && (urls.is_empty() || urls == old_defaults) {
            info!("config.toml is from an older version; using the current default DoH servers");
            cfg.upstream.doh = UpstreamConfig::default().doh;
        }
        Ok(cfg)
    }

    pub fn load_or_create() -> Result<Self> {
        let path = Self::path();
        std::fs::create_dir_all(data_dir()).context("creating data directory")?;
        if path.exists() {
            let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
            return Self::parse(&text).with_context(|| format!("parsing {}", path.display()));
        }
        let cfg = Config::default();
        let header = "# Foxhole configuration. Restart the service after editing (`foxhole on`).\n\
                      # Add more AdGuard-style / hosts / domain lists as extra [[lists]] entries.\n\n";
        std::fs::write(&path, format!("{header}{}", toml::to_string_pretty(&cfg)?))?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(text: &str) -> Vec<String> {
        Config::parse(text).unwrap().upstream.doh.into_iter().map(|s| s.host).collect()
    }

    /// The `[upstream]` section as 0.1.11 wrote it, listing `servers` (URL host names).
    fn old_config(servers: &[&str]) -> String {
        let mut t = String::from("[upstream]\ntimeout_ms = 1500\nfallback = [\"1.1.1.2:53\", \"9.9.9.9:53\"]\n");
        if servers.is_empty() {
            t += "doh = []\n";
        }
        for s in servers {
            t += &format!("[[upstream.doh]]\nurl = \"https://{s}/dns-query\"\nhost = \"{s}\"\nips = [\"192.0.2.1\"]\n");
        }
        t
    }

    const DEFAULTS: [&str; 3] = ["security.cloudflare-dns.com", "dns.quad9.net", "dnsbunker.org"];

    #[test]
    fn old_default_servers_are_updated() {
        assert_eq!(hosts(&old_config(&DEFAULTS[..2])), DEFAULTS);
        assert_eq!(hosts(&old_config(&[])), DEFAULTS);
    }

    #[test]
    fn chosen_servers_are_kept() {
        assert_eq!(hosts(&old_config(&["doh.example"])), ["doh.example"]);
        // A current config that leaves DNSBunker out.
        let current = old_config(&DEFAULTS[..2]).replace("fallback", "# fallback");
        assert_eq!(hosts(&current), DEFAULTS[..2]);
    }

    #[test]
    fn default_config_round_trips_without_plain_dns() {
        let text = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(!text.contains("fallback"));
        assert_eq!(hosts(&text), DEFAULTS);
    }
}
