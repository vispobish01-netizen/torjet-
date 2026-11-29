//! Structured configuration (`/etc/torjet/config.toml`) and one-time migration
//! from legacy `/etc/torjet/torrc`.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::paths::{CONFIG_DIR, CONFIG_TOML_PATH, TORRC_PATH};

pub const PROFILES: &[&str] = &["balanced", "strict", "bridges", "proxy-chain"];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TorjetConfig {
    pub general: GeneralConfig,
    pub tor: TorConfig,
    pub firewall: FirewallConfig,
    pub dns: DnsConfig,
    pub onion_services: OnionServicesConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GeneralConfig {
    pub profile: String,
    /// `auto` (prefers nftables, falls back to iptables), `nftables`, or `iptables`.
    pub firewall_backend: String,
    /// Automatically rotate to the next configured bridge if bootstrap stalls.
    pub auto_failover_bridges: bool,
    pub bootstrap_stall_secs: u64,
    /// TUI color theme: `auto` (checks `~/.config/torjet/theme.toml`, Omarchy, and
    /// pywal/wallust before falling back to `onion-midnight`), `onion-midnight`,
    /// `tokyo-night`, `catppuccin`, `terminal-ansi`, `omarchy`, `pywal`, or `custom`.
    pub theme: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TorConfig {
    pub use_bridges: bool,
    /// Two-letter ISO country codes without braces, e.g. ["DE", "NL"]. Empty = automatic.
    pub exit_nodes: Vec<String>,
    pub exclude_nodes: Vec<String>,
    pub strict_nodes: bool,
    pub max_circuit_dirtiness: u32,
    /// Optional upstream proxy (`socks5://127.0.0.1:10808` or `http://127.0.0.1:8080`)
    /// so Tor can chain through Xray / sing-box / SSH on heavily censored networks.
    pub upstream_proxy: String,
    pub bridges: Vec<BridgeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeEntry {
    pub raw: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub label: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FirewallConfig {
    pub block_ipv6: bool,
    /// Block forwarded packets (Docker, VMs, hotspot) so they never leak around OUTPUT.
    pub block_forward: bool,
    /// Strict untrusted-WiFi isolation: block RFC1918 LAN access too.
    pub block_lan: bool,
    /// Send TCP RST for locally blocked clearnet sockets so pre-existing apps fail fast.
    pub tcp_reset_on_reject: bool,
    /// Only these interfaces may bypass the tunnel (e.g. Tailscale VPN without exposing ISP CGNAT).
    pub bypass_interfaces: Vec<String>,
    pub bypass_uids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct DnsConfig {
    /// `forwarder` (self-contained caching + query log) or `redirect` (kernel-only NAT to 5353).
    pub mode: String,
    pub listen_addr: String,
    pub cache_ttl_secs: u64,
    pub log_queries: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct OnionServicesConfig {
    pub forwards: Vec<OnionForward>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnionForward {
    pub name: String,
    pub virtual_port: u16,
    pub target: String,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            profile: "balanced".to_string(),
            firewall_backend: "auto".to_string(),
            auto_failover_bridges: true,
            bootstrap_stall_secs: 30,
            theme: "auto".to_string(),
        }
    }
}

impl Default for TorConfig {
    fn default() -> Self {
        Self {
            use_bridges: false,
            exit_nodes: Vec::new(),
            exclude_nodes: Vec::new(),
            strict_nodes: false,
            max_circuit_dirtiness: 600,
            upstream_proxy: String::new(),
            bridges: Vec::new(),
        }
    }
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            block_ipv6: true,
            block_forward: true,
            block_lan: false,
            tcp_reset_on_reject: true,
            bypass_interfaces: vec!["tailscale0".to_string()],
            bypass_uids: Vec::new(),
        }
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: "forwarder".to_string(),
            listen_addr: "127.0.0.1:53".to_string(),
            cache_ttl_secs: 60,
            log_queries: true,
        }
    }
}

impl TorjetConfig {
    /// Load `/etc/torjet/config.toml`. If absent and legacy `/etc/torjet/torrc`
    /// exists, migrate user bridges/options into `config.toml` automatically.
    pub fn load_or_init() -> Result<Self> {
        let cfg_path = Path::new(CONFIG_TOML_PATH);
        if cfg_path.exists() {
            let text = fs::read_to_string(cfg_path)
                .with_context(|| format!("reading {}", cfg_path.display()))?;
            let mut cfg: Self = toml::from_str(&text)
                .with_context(|| format!("parsing {}", cfg_path.display()))?;
            cfg.normalize();
            return Ok(cfg);
        }

        let legacy_path = Path::new(TORRC_PATH);
        let cfg = if legacy_path.exists() {
            let raw = fs::read_to_string(legacy_path).unwrap_or_default();
            Self::migrate_from_legacy_torrc(&raw)
        } else {
            Self::default()
        };

        // Only persist automatically if we have permissions (e.g. root).
        if unsafe { libc::geteuid() } == 0 {
            let _ = cfg.save();
        }
        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(Path::new(CONFIG_TOML_PATH))
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        let mut copy = self.clone();
        copy.normalize();
        let body = format!(
            "# Torjet structured configuration (generated/managed by torjet)\n\
             # Edit via `torjet config edit` or TUI, or manually and run `torjet config verify`.\n\n{}",
            toml::to_string_pretty(&copy).context("serializing config.toml")?
        );
        write_atomic_etc_file(path, &body)
    }

    pub fn normalize(&mut self) {
        self.tor.exit_nodes = normalize_country_list(&self.tor.exit_nodes);
        self.tor.exclude_nodes = normalize_country_list(&self.tor.exclude_nodes);
        if self.tor.max_circuit_dirtiness < 30 {
            self.tor.max_circuit_dirtiness = 600;
        }
        if self.general.bootstrap_stall_secs < 10 {
            self.general.bootstrap_stall_secs = 30;
        }
        if self.general.theme.trim().is_empty() {
            self.general.theme = "auto".into();
        } else {
            self.general.theme = self.general.theme.trim().to_ascii_lowercase();
        }
        // Deduplicate bridges preserving order
        let mut seen = HashSet::new();
        self.tor.bridges.retain(|b| {
            let norm = normalize_bridge_raw(&b.raw);
            if norm.is_empty() {
                return false;
            }
            seen.insert(norm)
        });
        for b in &mut self.tor.bridges {
            b.raw = normalize_bridge_raw(&b.raw);
        }
    }

    pub fn apply_profile(&mut self, profile: &str) -> Result<()> {
        match profile {
            "balanced" => {
                self.general.profile = "balanced".into();
                self.firewall.block_lan = false;
                self.firewall.block_forward = true;
                self.firewall.block_ipv6 = true;
                self.tor.strict_nodes = false;
            }
            "strict" => {
                self.general.profile = "strict".into();
                self.firewall.block_lan = true;
                self.firewall.block_forward = true;
                self.firewall.block_ipv6 = true;
                self.tor.max_circuit_dirtiness = 300;
            }
            "bridges" => {
                self.general.profile = "bridges".into();
                self.tor.use_bridges = true;
                self.general.auto_failover_bridges = true;
            }
            "proxy-chain" => {
                self.general.profile = "proxy-chain".into();
                if self.tor.upstream_proxy.trim().is_empty() {
                    self.tor.upstream_proxy = "socks5://127.0.0.1:10808".into();
                }
            }
            other => bail!("unknown profile `{other}` (expected one of: {})", PROFILES.join(", ")),
        }
        Ok(())
    }

    pub fn enabled_bridges(&self) -> Vec<crate::torrc::BridgeLine> {
        self.tor
            .bridges
            .iter()
            .filter(|b| b.enabled)
            .filter_map(|b| crate::torrc::parse_bridge_line(&b.raw))
            .collect()
    }

    /// Migrates bridges, exit/exclude rules, and bridge mode from a legacy `torrc` file
    /// without carrying over duplicated comment headers or bad defaults.
    pub fn migrate_from_legacy_torrc(raw: &str) -> Self {
        let mut cfg = Self::default();
        let mut seen = HashSet::new();

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();

            if lower.starts_with("usebridges ") || lower.starts_with("usebridges\t") {
                if let Some(val) = trimmed.split_whitespace().nth(1) {
                    cfg.tor.use_bridges = val == "1";
                }
            } else if lower.starts_with("strictnodes ") || lower.starts_with("strictnodes\t") {
                if let Some(val) = trimmed.split_whitespace().nth(1) {
                    cfg.tor.strict_nodes = val == "1";
                }
            } else if lower.starts_with("exitnodes ") || lower.starts_with("exitnodes\t") {
                let rest = trimmed["ExitNodes".len()..].trim();
                cfg.tor.exit_nodes = parse_torrc_country_list(rest);
            } else if lower.starts_with("excludenodes ") || lower.starts_with("excludenodes\t") {
                let rest = trimmed["ExcludeNodes".len()..].trim();
                cfg.tor.exclude_nodes = parse_torrc_country_list(rest);
            } else if lower.starts_with("maxcircuitdirtiness ") || lower.starts_with("maxcircuitdirtiness\t") {
                if let Some(v) = trimmed.split_whitespace().nth(1).and_then(|s| s.parse().ok()) {
                    cfg.tor.max_circuit_dirtiness = v;
                }
            } else if lower.starts_with("socks5proxy ") {
                if let Some(v) = trimmed.split_whitespace().nth(1) {
                    cfg.tor.upstream_proxy = format!("socks5://{v}");
                }
            } else if lower.starts_with("httpsproxy ") {
                if let Some(v) = trimmed.split_whitespace().nth(1) {
                    cfg.tor.upstream_proxy = format!("http://{v}");
                }
            } else if lower.starts_with("bridge ") || lower.starts_with("bridge\t") {
                let norm = normalize_bridge_raw(trimmed);
                if seen.insert(norm.clone()) {
                    cfg.tor.bridges.push(BridgeEntry {
                        raw: norm,
                        enabled: true,
                        label: String::new(),
                    });
                }
            } else if trimmed.starts_with('#') {
                let uncommented = trimmed.trim_start_matches('#').trim();
                let u_low = uncommented.to_ascii_lowercase();
                if (u_low.starts_with("bridge ") || u_low.starts_with("bridge\t"))
                    && crate::torrc::is_real_commented_bridge(uncommented)
                {
                    let norm = normalize_bridge_raw(uncommented);
                    if seen.insert(norm.clone()) {
                        cfg.tor.bridges.push(BridgeEntry {
                            raw: norm,
                            enabled: false,
                            label: "migrated-disabled".to_string(),
                        });
                    }
                }
            }
        }

        cfg.normalize();
        cfg
    }
}

/// Atomically writes a configuration file under `/etc/torjet` with `root:torjet-tor`
/// (`0640`) permissions so the unprivileged Tor user can read configs cleanly.
pub(crate) fn write_atomic_etc_file(path: &Path, body: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    fs::write(&tmp, body).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o640));
        if unsafe { libc::geteuid() } == 0 {
            if let Ok((_, gid)) = crate::process::tor_user_ids() {
                if let Ok(c_path) = std::ffi::CString::new(tmp.to_string_lossy().as_bytes()) {
                    unsafe { libc::chown(c_path.as_ptr(), 0, gid as libc::gid_t) };
                }
            }
            if path.parent() == Some(Path::new(CONFIG_DIR)) {
                if let Ok((_, gid)) = crate::process::tor_user_ids() {
                    if let Ok(c_dir) = std::ffi::CString::new(CONFIG_DIR) {
                        unsafe { libc::chown(c_dir.as_ptr(), 0, gid as libc::gid_t) };
                    }
                    let _ = fs::set_permissions(CONFIG_DIR, fs::Permissions::from_mode(0o750));
                }
            }
        }
    }
    fs::rename(&tmp, path).with_context(|| format!("renaming to {}", path.display()))?;
    Ok(())
}

pub fn normalize_bridge_raw(raw: &str) -> String {
    let mut s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    // Strip markdown/list bullets or wrapping quotes if copied from chat/browser
    s = s.trim_start_matches(['-', '*', '•']).trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"'))
            || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s = s[1..s.len() - 1].trim();
    }
    if s.is_empty() {
        return String::new();
    }
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("bridge ") || lower.starts_with("bridge\t") {
        let rest = s[6..].trim_start();
        format!("Bridge {}", rest.split_whitespace().collect::<Vec<_>>().join(" "))
    } else {
        format!("Bridge {}", s.split_whitespace().collect::<Vec<_>>().join(" "))
    }
}

pub fn normalize_country_list(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let code = item
            .trim()
            .trim_matches(|c| c == '{' || c == '}')
            .to_ascii_uppercase();
        if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) && seen.insert(code.clone()) {
            out.push(code);
        }
    }
    out
}

fn parse_torrc_country_list(rest: &str) -> Vec<String> {
    let items: Vec<String> = rest.split(',').map(|s| s.to_string()).collect();
    normalize_country_list(&items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_is_safe() {
        let cfg = TorjetConfig::default();
        assert!(cfg.tor.exit_nodes.is_empty(), "must not pin ExitNodes {{US}} by default");
        assert!(!cfg.tor.strict_nodes);
        assert_eq!(cfg.tor.max_circuit_dirtiness, 600);
        assert!(cfg.firewall.block_ipv6);
        assert!(cfg.firewall.block_forward);
        assert_eq!(cfg.firewall.bypass_interfaces, vec!["tailscale0".to_string()]);
    }

    #[test]
    fn test_migrate_legacy_torrc_dedups_and_ignores_placeholders() {
        let legacy = r#"
# Bridge obfs4 X.X.X.X:PORT FINGERPRINT cert=...
UseBridges 1
ExitNodes {US}
ExcludeNodes {IR},{CN}
StrictNodes 1
# Bridges added by Torjet Bridge Manager:
#Bridge obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=abc
#Bridge obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=abc
Bridge obfs4 185.177.207.198:12198 D1CE1F04CB31EEECA9D1AA890C6958EB2CADAFE1 cert=xyz
"#;
        let cfg = TorjetConfig::migrate_from_legacy_torrc(legacy);
        assert!(cfg.tor.use_bridges);
        assert!(cfg.tor.strict_nodes);
        assert_eq!(cfg.tor.exit_nodes, vec!["US"]);
        assert_eq!(cfg.tor.exclude_nodes, vec!["IR", "CN"]);
        assert_eq!(cfg.tor.bridges.len(), 2);
        assert!(!cfg.tor.bridges[0].enabled);
        assert!(cfg.tor.bridges[1].enabled);
    }

    #[test]
    fn test_toml_roundtrip() {
        let mut cfg = TorjetConfig::default();
        cfg.tor.exit_nodes = vec!["de".into(), "{NL}".into()];
        cfg.tor.bridges.push(BridgeEntry {
            raw: "obfs4 1.2.3.4:443 FINGERPRINT cert=abc".into(),
            enabled: true,
            label: "fast".into(),
        });
        cfg.normalize();
        let s = toml::to_string_pretty(&cfg).unwrap();
        let parsed: TorjetConfig = toml::from_str(&s).unwrap();
        assert_eq!(parsed.tor.exit_nodes, vec!["DE", "NL"]);
        assert_eq!(parsed.tor.bridges[0].raw, "Bridge obfs4 1.2.3.4:443 FINGERPRINT cert=abc");
    }

    #[test]
    fn test_normalize_bridge_raw_strips_bullets_and_quotes() {
        assert_eq!(
            normalize_bridge_raw(r#"  - "obfs4 1.2.3.4:443 FP cert=xyz iat-mode=0"  "#),
            "Bridge obfs4 1.2.3.4:443 FP cert=xyz iat-mode=0"
        );
        assert_eq!(
            normalize_bridge_raw("Bridge webtunnel [2001:db8::1]:443 FP url=https://ex.com/a"),
            "Bridge webtunnel [2001:db8::1]:443 FP url=https://ex.com/a"
        );
    }
}
