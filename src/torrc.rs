//! Deterministic Tor configuration generation (`/run/torjet/torrc`),
//! `tor --verify-config` validation, bridge parsing/rotation, and Moat fetching.

use anyhow::{bail, Context, Result};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::config::{normalize_bridge_raw, BridgeEntry, TorjetConfig};
use crate::paths::*;

pub const DEFAULTS_URL: &str = "https://bridges.torproject.org/moat/circumvention/defaults";
pub const BUILTIN_URL: &str = "https://bridges.torproject.org/moat/circumvention/builtin";

#[derive(Debug, Clone)]
pub struct BridgeLine {
    pub transport: String,
    pub address: String,
    pub raw: String,
}

impl BridgeLine {
    pub fn probe_target(&self) -> String {
        extract_probe_target(&self.transport, &self.address, &self.raw)
    }
}

/// Deterministic generation of `/run/torjet/torrc` from `TorjetConfig` plus
/// optional `/etc/torjet/torrc.custom` user overrides.
pub fn render_torrc(cfg: &TorjetConfig, custom_extra: Option<&str>) -> String {
    render_torrc_with(cfg, custom_extra, find_transport_bin)
}

fn render_torrc_with<'a, F>(
    cfg: &TorjetConfig,
    custom_extra: Option<&str>,
    lookup_transport: F,
) -> String
where
    F: Fn(&str) -> Option<&'a str>,
{
    let mut out = String::with_capacity(2048);
    out.push_str("# Generated deterministically by torjet from /etc/torjet/config.toml\n");
    out.push_str("# Do not edit directly — edit /etc/torjet/config.toml or /etc/torjet/torrc.custom.\n\n");

    out.push_str(&format!("DataDirectory {DATA_DIR}\n"));
    out.push_str("RunAsDaemon 0\n");
    out.push_str("Log notice stdout\n\n");

    out.push_str(&format!("SocksPort 127.0.0.1:{SOCKS_PORT}\n"));
    out.push_str(&format!("TransPort 127.0.0.1:{TRANS_PORT}\n"));
    out.push_str("TransProxyType default\n");
    out.push_str(&format!("DNSPort 127.0.0.1:{DNS_PORT}\n"));
    out.push_str(&format!("VirtualAddrNetwork {VIRTUAL_ADDR_NET}\n"));
    out.push_str("AutomapHostsOnResolve 1\n");
    out.push_str(&format!("MaxCircuitDirtiness {}\n", cfg.tor.max_circuit_dirtiness));
    out.push_str("SafeLogging 1\n");
    out.push_str("ClientUseIPv6 0\n\n");

    out.push_str(&format!("ControlPort 127.0.0.1:{CONTROL_PORT}\n"));
    out.push_str("CookieAuthentication 1\n");
    out.push_str(&format!("CookieAuthFile {COOKIE_PATH}\n"));
    out.push_str("CookieAuthFileGroupReadable 1\n\n");

    // Upstream proxy chaining (e.g. Tor over Xray / sing-box / SSH SOCKS5)
    let proxy = cfg.tor.upstream_proxy.trim();
    if !proxy.is_empty() {
        if let Some(addr) = proxy
            .strip_prefix("socks5://")
            .or_else(|| proxy.strip_prefix("socks://"))
        {
            out.push_str(&format!("Socks5Proxy {}\n", addr.trim_end_matches('/')));
        } else if let Some(addr) = proxy
            .strip_prefix("https://")
            .or_else(|| proxy.strip_prefix("http://"))
        {
            out.push_str(&format!("HTTPSProxy {}\n", addr.trim_end_matches('/')));
        } else {
            out.push_str(&format!("Socks5Proxy {}\n", proxy.trim_end_matches('/')));
        }
        out.push('\n');
    }

    // Bridges + only the required pluggable transport plugins
    let enabled_bridges: Vec<BridgeLine> = cfg
        .tor
        .bridges
        .iter()
        .filter(|b| b.enabled)
        .filter_map(|b| parse_bridge_line(&b.raw))
        .collect();

    if cfg.tor.use_bridges && !enabled_bridges.is_empty() {
        out.push_str("UseBridges 1\n");
        let mut needed_transports = BTreeSet::new();
        for b in &enabled_bridges {
            let t = b.transport.to_ascii_lowercase();
            if t != "vanilla" {
                needed_transports.insert(t);
            }
        }
        for t in &needed_transports {
            if let Some(bin) = lookup_transport(t) {
                out.push_str(&format!("ClientTransportPlugin {t} exec {bin}\n"));
            } else {
                out.push_str(&format!("# Warning: missing ClientTransportPlugin binary for {t}\n"));
            }
        }
        for b in &enabled_bridges {
            out.push_str(&format!("{}\n", b.raw));
        }
    } else {
        out.push_str("UseBridges 0\n");
    }
    out.push('\n');

    if !cfg.tor.exit_nodes.is_empty() {
        let formatted: Vec<String> = cfg.tor.exit_nodes.iter().map(|c| format!("{{{c}}}")).collect();
        out.push_str(&format!("ExitNodes {}\n", formatted.join(",")));
    }
    if !cfg.tor.exclude_nodes.is_empty() {
        let formatted: Vec<String> = cfg.tor.exclude_nodes.iter().map(|c| format!("{{{c}}}")).collect();
        out.push_str(&format!("ExcludeNodes {}\n", formatted.join(",")));
    }
    if cfg.tor.strict_nodes && (!cfg.tor.exit_nodes.is_empty() || !cfg.tor.exclude_nodes.is_empty()) {
        out.push_str("StrictNodes 1\n");
    }

    if !cfg.onion_services.forwards.is_empty() {
        out.push('\n');
        let mut by_name: std::collections::BTreeMap<&str, Vec<&crate::config::OnionForward>> =
            std::collections::BTreeMap::new();
        for fwd in &cfg.onion_services.forwards {
            let clean_name = fwd.name.trim();
            if !clean_name.is_empty() && !clean_name.contains('/') && !clean_name.contains("..") {
                by_name.entry(clean_name).or_default().push(fwd);
            }
        }
        for (name, fwds) in by_name {
            out.push_str(&format!("HiddenServiceDir {ONION_DIR}/{name}\n"));
            for f in fwds {
                out.push_str(&format!("HiddenServicePort {} {}\n", f.virtual_port, f.target));
            }
        }
    }

    if let Some(extra) = custom_extra {
        let trimmed = extra.trim();
        if !trimmed.is_empty() {
            out.push_str("\n# --- Custom overrides (/etc/torjet/torrc.custom) ---\n");
            out.push_str(trimmed);
            out.push('\n');
        }
    }

    out
}

/// Writes `/run/torjet/torrc` (and ensures onion service dirs exist with `0700` owned by `torjet-tor`).
pub fn write_runtime_torrc(cfg: &TorjetConfig) -> Result<String> {
    fs::create_dir_all(RUN_DIR).with_context(|| format!("creating {RUN_DIR}"))?;
    let custom = fs::read_to_string(TORRC_CUSTOM_PATH).ok();
    let content = render_torrc(cfg, custom.as_deref());

    if !cfg.onion_services.forwards.is_empty() && unsafe { libc::geteuid() } == 0 {
        fs::create_dir_all(ONION_DIR).ok();
        for fwd in &cfg.onion_services.forwards {
            let clean = fwd.name.trim();
            if !clean.is_empty() && !clean.contains('/') && !clean.contains("..") {
                let d = Path::new(ONION_DIR).join(clean);
                let _ = fs::create_dir_all(&d);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
                }
            }
        }
        let _ = crate::process::chown_tor_user(ONION_DIR);
    }

    fs::write(RUNTIME_TORRC_PATH, &content).with_context(|| format!("writing {RUNTIME_TORRC_PATH}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(RUNTIME_TORRC_PATH, fs::Permissions::from_mode(0o644));
    }
    Ok(RUNTIME_TORRC_PATH.to_string())
}

/// Validates a torrc file using `tor --verify-config -f <path>` before starting/reloading Tor.
/// When running as root, drops privileges to `torjet-tor` so Tor validates ownership of
/// `/var/lib/torjet` under the exact runtime UID instead of failing as root.
pub fn verify_torrc_file(path: &str) -> Result<()> {
    let tor_bin = find_tor_bin();
    let mut cmd = Command::new(tor_bin);
    cmd.args(["--verify-config", "-f", path]);

    let mut temp_dir: Option<std::path::PathBuf> = None;
    if unsafe { libc::geteuid() } == 0 {
        let (uid, gid) = crate::process::tor_user_ids()?;
        crate::process::drop_privileges_cmd(&mut cmd, uid, gid);
    } else {
        let tmp = std::env::temp_dir().join(format!("torjet-verify-data-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o700));
        }
        cmd.arg("--DataDirectory").arg(&tmp);
        temp_dir = Some(tmp);
    }

    let out = cmd
        .output()
        .with_context(|| format!("running {tor_bin} --verify-config"))?;
    if let Some(d) = temp_dir {
        let _ = fs::remove_dir_all(d);
    }
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = format!("{stdout}\n{stderr}").trim().to_string();
        bail!("torrc validation failed:\n{msg}");
    }
    Ok(())
}

pub fn check_config_warnings(cfg: &TorjetConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    let enabled: Vec<BridgeLine> = cfg.enabled_bridges();
    if cfg.tor.use_bridges && enabled.is_empty() {
        warnings.push("UseBridges is enabled, but no bridges are enabled — Tor will fall back to direct guard relays until a bridge is enabled.".into());
    }
    let mut checked = HashSet::new();
    for b in &enabled {
        let t = b.transport.to_ascii_lowercase();
        if t != "vanilla" && checked.insert(t.clone()) && find_transport_bin(&t).is_none() {
            warnings.push(format!(
                "bridge transport `{t}` is enabled, but its binary is missing (install `lyrebird` or `snowflake-client`)."
            ));
        }
    }
    warnings
}

pub fn check_bridge_warnings(selected_bridge_lines: &[String]) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut checked = HashSet::new();
    for line in selected_bridge_lines {
        if let Some(b) = parse_bridge_line(line) {
            let t = b.transport.to_ascii_lowercase();
            if t != "vanilla" && checked.insert(t.clone()) && find_transport_bin(&t).is_none() {
                warnings.push(format!(
                    "{t} bridge selected, but transport binary for `{t}` is not installed."
                ));
            }
        }
    }
    warnings
}

pub fn extract_probe_target(transport: &str, address: &str, raw: &str) -> String {
    let t_lower = transport.to_ascii_lowercase();
    if t_lower == "webtunnel" {
        if let Some(host_part) = extract_url_host(raw) {
            return normalize_host_port(&host_part, 443);
        }
    } else if t_lower == "snowflake" || t_lower == "meek_lite" || t_lower == "meek" {
        if let Some(pos) = raw.find("fronts=").or_else(|| raw.find("front=")) {
            let key_len = if raw[pos..].starts_with("fronts=") {
                "fronts=".len()
            } else {
                "front=".len()
            };
            let after = &raw[pos + key_len..];
            let front_list: String = after
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '"')
                .collect();
            if let Some(first_front) = front_list.split(',').next() {
                let trimmed = first_front.trim().trim_matches('"');
                if !trimmed.is_empty() {
                    return normalize_host_port(trimmed, 443);
                }
            }
        }
        if let Some(host_part) = extract_url_host(raw) {
            return normalize_host_port(&host_part, 443);
        }
    }
    address.to_string()
}

fn extract_url_host(raw: &str) -> Option<String> {
    let pos = raw.find("url=https://").or_else(|| raw.find("url=\"https://"))?;
    let offset = if raw[pos..].starts_with("url=\"https://") {
        "url=\"https://".len()
    } else {
        "url=https://".len()
    };
    let after = &raw[pos + offset..];
    let host_part: String = after
        .chars()
        .take_while(|c| !c.is_whitespace() && *c != '/' && *c != '"' && *c != '?')
        .collect();
    if host_part.is_empty() {
        None
    } else {
        Some(host_part)
    }
}

fn normalize_host_port(host: &str, default_port: u16) -> String {
    if host.starts_with('[') {
        if let Some((h, p)) = host.rsplit_once(':') {
            if h.ends_with(']') && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                return host.to_string();
            }
        }
        format!("{host}:{default_port}")
    } else if let Some((h, p)) = host.split_once(':') {
        if !h.contains(':') && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            host.to_string()
        } else {
            format!("{host}:{default_port}")
        }
    } else {
        format!("{host}:{default_port}")
    }
}

pub fn looks_like_address(s: &str) -> bool {
    if s.starts_with('[') {
        if let Some((host, port)) = s.rsplit_once(':') {
            host.ends_with(']') && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
        } else {
            false
        }
    } else if let Some((host, port)) = s.split_once(':') {
        !host.is_empty() && !host.contains(':') && !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
    } else {
        false
    }
}

pub fn parse_bridge_line(line: &str) -> Option<BridgeLine> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let without_bridge = if lower.starts_with("bridge ") || lower.starts_with("bridge\t") {
        trimmed[6..].trim_start()
    } else {
        trimmed
    };
    let parts: Vec<&str> = without_bridge.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    if looks_like_address(parts[0]) {
        Some(BridgeLine {
            transport: "vanilla".to_string(),
            address: parts[0].to_string(),
            raw: normalize_bridge_raw(trimmed),
        })
    } else if parts.len() >= 2 && looks_like_address(parts[1]) {
        Some(BridgeLine {
            transport: parts[0].to_string(),
            address: parts[1].to_string(),
            raw: normalize_bridge_raw(trimmed),
        })
    } else {
        None
    }
}

pub fn is_real_commented_bridge(uncommented: &str) -> bool {
    let Some(b) = parse_bridge_line(uncommented) else {
        return false;
    };
    looks_like_address(&b.address) && !b.address.to_ascii_lowercase().starts_with("x.x.x.x:")
}

/// Rotates bridges inside `TorjetConfig`:
/// - If 2+ enabled bridges exist, moves the first enabled bridge to the end among enabled bridges.
/// - If 1 enabled bridge and 1+ disabled bridges exist, disables current and enables the next disabled one.
/// - If 0 enabled bridges and 1+ disabled bridges exist, enables the first one and sets `use_bridges = true`.
pub fn rotate_bridges_in_config(cfg: &mut TorjetConfig) -> Option<BridgeLine> {
    let enabled_idx: Vec<usize> = cfg
        .tor
        .bridges
        .iter()
        .enumerate()
        .filter(|(_, b)| b.enabled)
        .map(|(i, _)| i)
        .collect();
    let disabled_idx: Vec<usize> = cfg
        .tor
        .bridges
        .iter()
        .enumerate()
        .filter(|(_, b)| !b.enabled)
        .map(|(i, _)| i)
        .collect();

    if enabled_idx.len() >= 2 {
        let first = cfg.tor.bridges[enabled_idx[0]].clone();
        for w in enabled_idx.windows(2) {
            cfg.tor.bridges[w[0]] = cfg.tor.bridges[w[1]].clone();
        }
        cfg.tor.bridges[*enabled_idx.last().unwrap()] = first;
        cfg.tor.use_bridges = true;
        parse_bridge_line(&cfg.tor.bridges[enabled_idx[0]].raw)
    } else if enabled_idx.len() == 1 && !disabled_idx.is_empty() {
        let cur = enabled_idx[0];
        let next = disabled_idx.iter().copied().find(|&i| i > cur).unwrap_or(disabled_idx[0]);
        cfg.tor.bridges[cur].enabled = false;
        cfg.tor.bridges[next].enabled = true;
        cfg.tor.use_bridges = true;
        parse_bridge_line(&cfg.tor.bridges[next].raw)
    } else if enabled_idx.is_empty() && !disabled_idx.is_empty() {
        let next = disabled_idx[0];
        cfg.tor.bridges[next].enabled = true;
        cfg.tor.use_bridges = true;
        parse_bridge_line(&cfg.tor.bridges[next].raw)
    } else {
        None
    }
}

pub fn apply_selected_bridges_to_config(
    cfg: &mut TorjetConfig,
    selected_lines: &[String],
    replace: bool,
) -> usize {
    let mut added = 0usize;
    if replace {
        cfg.tor.bridges.clear();
    }
    let mut existing: HashSet<String> = cfg
        .tor
        .bridges
        .iter()
        .map(|b| normalize_bridge_raw(&b.raw))
        .collect();
    for line in selected_lines {
        let norm = normalize_bridge_raw(line);
        if norm.is_empty() || parse_bridge_line(&norm).is_none() {
            continue;
        }
        if existing.insert(norm.clone()) {
            cfg.tor.bridges.push(BridgeEntry {
                raw: norm,
                enabled: true,
                label: "moat".to_string(),
            });
            added += 1;
        }
    }
    if !cfg.tor.bridges.is_empty() {
        cfg.tor.use_bridges = true;
    }
    cfg.normalize();
    added
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct MoatDefaultsResponse {
    #[serde(default)]
    pub settings: Vec<MoatSetting>,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct MoatSetting {
    pub bridges: MoatBridges,
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct MoatBridges {
    #[serde(rename = "type")]
    pub bridge_type: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub bridge_strings: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FetchedBridge {
    pub transport: String,
    pub source: String,
    pub address: String,
    pub raw: String,
}

impl FetchedBridge {
    pub fn probe_target(&self) -> String {
        extract_probe_target(&self.transport, &self.address, &self.raw)
    }
}

fn curl_moat_url(url: &str, upstream_proxy: Option<&str>) -> Result<String> {
    let direct_cmd = Command::new("curl")
        .args(["-4", "-fsS", "--max-time", "8", url])
        .output();

    if let Ok(out) = direct_cmd {
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).to_string());
        }
    }

    // Try local Tor SOCKS5 proxy
    let socks_cmd = Command::new("curl")
        .args([
            "-4",
            "-fsS",
            "--socks5-hostname",
            &format!("127.0.0.1:{SOCKS_PORT}"),
            "--max-time",
            "15",
            url,
        ])
        .output();

    if let Ok(out) = socks_cmd {
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).to_string());
        }
    }

    // Try configured upstream proxy (e.g. Xray/sing-box/SSH) if present!
    if let Some(proxy) = upstream_proxy {
        let p = proxy.trim();
        if !p.is_empty() {
            let proxy_flag = if p.starts_with("http://") || p.starts_with("https://") {
                ("--proxy", p.to_string())
            } else {
                (
                    "--socks5-hostname",
                    p.trim_start_matches("socks5://")
                        .trim_start_matches("socks://")
                        .to_string(),
                )
            };
            let up_cmd = Command::new("curl")
                .args(["-4", "-fsS", proxy_flag.0, &proxy_flag.1, "--max-time", "12", url])
                .output();
            if let Ok(out) = up_cmd {
                if out.status.success() {
                    return Ok(String::from_utf8_lossy(&out.stdout).to_string());
                }
            }
        }
    }

    bail!("failed to fetch {url} directly, via Tor SOCKS, or via upstream proxy")
}

/// Fetches bridges from Tor Project (`bridges.torproject.org` Moat defaults + builtin).
/// Tries direct connection first, then Tor SOCKS5 (`127.0.0.1:9050`),
/// and finally any configured upstream proxy.
pub fn fetch_moat_defaults_with_proxy(upstream_proxy: Option<&str>) -> Result<Vec<FetchedBridge>> {
    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    let mut any_ok = false;

    if let Ok(body) = curl_moat_url(DEFAULTS_URL, upstream_proxy) {
        if let Ok(items) = parse_moat_defaults_json(&body) {
            any_ok = true;
            for b in items {
                if seen.insert(b.raw.clone()) {
                    merged.push(b);
                }
            }
        }
    }

    if let Ok(body) = curl_moat_url(BUILTIN_URL, upstream_proxy) {
        if let Ok(items) = parse_moat_builtin_json(&body) {
            any_ok = true;
            for b in items {
                if seen.insert(b.raw.clone()) {
                    merged.push(b);
                }
            }
        }
    }

    if any_ok && !merged.is_empty() {
        return Ok(merged);
    }

    bail!("failed to fetch bridges from bridges.torproject.org (direct, Tor SOCKS, and upstream proxy all failed — press 'n' or paste custom bridges directly)")
}

pub fn parse_moat_builtin_json(json_str: &str) -> Result<Vec<FetchedBridge>> {
    let map: std::collections::BTreeMap<String, Vec<String>> =
        serde_json::from_str(json_str).context("parsing moat builtin bridges JSON")?;
    let mut fetched = Vec::new();
    for (key, lines) in map {
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(parsed) = parse_bridge_line(trimmed) {
                fetched.push(FetchedBridge {
                    transport: if parsed.transport == "vanilla" {
                        key.clone()
                    } else {
                        parsed.transport
                    },
                    source: "builtin".to_string(),
                    address: parsed.address,
                    raw: parsed.raw,
                });
            }
        }
    }
    Ok(fetched)
}

pub fn parse_moat_defaults_json(json_str: &str) -> Result<Vec<FetchedBridge>> {
    let resp: MoatDefaultsResponse =
        serde_json::from_str(json_str).context("parsing moat circumvention defaults JSON")?;

    let mut fetched = Vec::new();
    for setting in resp.settings {
        let b = setting.bridges;
        let transport = b.bridge_type;
        let source = b.source;

        for line in b.bridge_strings {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            let address = if !parts.is_empty() && looks_like_address(parts[0]) {
                parts[0].to_string()
            } else if parts.len() >= 2 && looks_like_address(parts[1]) {
                parts[1].to_string()
            } else if parts.len() >= 3 && looks_like_address(parts[2]) {
                parts[2].to_string()
            } else if !parts.is_empty() {
                parts[0].to_string()
            } else {
                "unknown".to_string()
            };

            fetched.push(FetchedBridge {
                transport: transport.clone(),
                source: source.clone(),
                address,
                raw: normalize_bridge_raw(trimmed),
            });
        }
    }
    Ok(fetched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_torrc_defaults_no_us_pinning() {
        let cfg = TorjetConfig::default();
        let rc = render_torrc(&cfg, None);
        assert!(rc.contains("TransPort 127.0.0.1:9040"));
        assert!(rc.contains("DNSPort 127.0.0.1:5353"));
        assert!(rc.contains("SocksPort 127.0.0.1:9050"));
        assert!(rc.contains("ControlPort 127.0.0.1:9051"));
        assert!(rc.contains("CookieAuthFile /run/torjet/control_auth_cookie"));
        assert!(rc.contains("CookieAuthFileGroupReadable 1"));
        assert!(rc.contains("UseBridges 0"));
        assert!(!rc.contains("ExitNodes"));
        assert!(!rc.contains("StrictNodes"));
    }

    #[test]
    fn test_render_torrc_with_bridges_and_proxy() {
        let mut cfg = TorjetConfig::default();
        cfg.tor.use_bridges = true;
        cfg.tor.upstream_proxy = "socks5://127.0.0.1:10808".into();
        cfg.tor.exit_nodes = vec!["DE".into(), "NL".into()];
        cfg.tor.strict_nodes = true;
        cfg.tor.bridges.push(BridgeEntry {
            raw: "obfs4 1.2.3.4:443 FINGERPRINT cert=abc".into(),
            enabled: true,
            label: "".into(),
        });
        let rc = render_torrc_with(&cfg, Some("LearnCircuitBuildTimeout 0"), |t| {
            (t == "obfs4").then_some("/usr/bin/lyrebird")
        });
        assert!(rc.contains("Socks5Proxy 127.0.0.1:10808"));
        assert!(rc.contains("UseBridges 1"));
        assert!(rc.contains("ClientTransportPlugin obfs4 exec /usr/bin/lyrebird"));
        assert!(!rc.contains("ClientTransportPlugin snowflake"));
        assert!(rc.contains("ExitNodes {DE},{NL}"));
        assert!(rc.contains("StrictNodes 1"));
        assert!(rc.contains("LearnCircuitBuildTimeout 0"));

        let rc_missing = render_torrc_with(&cfg, None, |_| None);
        assert!(rc_missing.contains("# Warning: missing ClientTransportPlugin binary for obfs4"));
    }

    #[test]
    fn test_looks_like_address() {
        assert!(looks_like_address("1.2.3.4:443"));
        assert!(looks_like_address("[2001:db8::1]:80"));
        assert!(!looks_like_address("obfs4"));
        assert!(!looks_like_address("2001:db8::1"));
    }

    #[test]
    fn test_extract_probe_target() {
        assert_eq!(
            extract_probe_target(
                "webtunnel",
                "[2001:db8::1]:443",
                r#"webtunnel [2001:db8::1]:443 url="https://custom.org:8443/secret""#
            ),
            "custom.org:8443"
        );
        assert_eq!(
            extract_probe_target(
                "snowflake",
                "192.0.2.3:80",
                "snowflake 192.0.2.3:80 fronts=app.datapacket.com,www.datapacket.com url=https://cdn.org/"
            ),
            "app.datapacket.com:443"
        );
        assert_eq!(
            extract_probe_target(
                "meek_lite",
                "192.0.2.20:80",
                "meek_lite 192.0.2.20:80 url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net"
            ),
            "www.phpmyadmin.net:443"
        );
    }

    #[test]
    fn test_parse_moat_builtin_json() {
        let json = r#"{
            "meek": ["meek_lite 192.0.2.20:80 url=https://1603026938.rsc.cdn77.org front=www.phpmyadmin.net"],
            "obfs4": ["obfs4 51.222.13.177:80 5EDAC3B810E12B01F6FD8050D2FD3E277B289A08 cert=2upl iat-mode=0"]
        }"#;
        let items = parse_moat_builtin_json(json).expect("parsed builtin");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].transport, "meek_lite");
        assert_eq!(items[0].probe_target(), "www.phpmyadmin.net:443");
        assert_eq!(items[1].transport, "obfs4");
        assert_eq!(items[1].address, "51.222.13.177:80");
    }

    #[test]
    fn test_rotate_bridges_in_config() {
        let mut cfg = TorjetConfig::default();
        cfg.tor.bridges = vec![
            BridgeEntry { raw: "Bridge obfs4 1.1.1.1:443 F1".into(), enabled: true, label: "".into() },
            BridgeEntry { raw: "Bridge obfs4 2.2.2.2:443 F2".into(), enabled: false, label: "".into() },
        ];
        let next = rotate_bridges_in_config(&mut cfg).unwrap();
        assert_eq!(next.address, "2.2.2.2:443");
        assert!(!cfg.tor.bridges[0].enabled);
        assert!(cfg.tor.bridges[1].enabled);
    }
}
