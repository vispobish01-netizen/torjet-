//! Kernel firewall engine for transparent Tor routing, lockdown, and
//! cgroup v2 per-app split tunneling.
//!
//! Primary backend: native atomic `nftables` (`table inet torjet`, `table inet torjet_apps`),
//! which handles IPv4 + IPv6 in one atomic transaction without snapshotting or clobbering
//! unrelated Docker / UFW / Firewalld / Tailscale rules.
//! Fallback backend: `iptables-restore` / `ip6tables-restore` when `nft` is unavailable.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::config::TorjetConfig;
use crate::paths::{
    find_nft_bin, has_nft, CGROUP_BYPASS_DIR, CGROUP_BYPASS_NAME, CGROUP_TUNNEL_DIR,
    CGROUP_TUNNEL_NAME, DNS_PORT, MODE_STATE_PATH, RUN_DIR, TRANS_PORT, VIRTUAL_ADDR_NET,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallBackend {
    Nftables,
    Iptables,
}

impl FirewallBackend {
    pub fn resolve(pref: &str) -> Self {
        match pref.trim().to_ascii_lowercase().as_str() {
            "iptables" => Self::Iptables,
            "nftables" => {
                if has_nft() {
                    Self::Nftables
                } else {
                    Self::Iptables
                }
            }
            _ => {
                if has_nft() {
                    Self::Nftables
                } else {
                    Self::Iptables
                }
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nftables => "nftables",
            Self::Iptables => "iptables",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallMode {
    Off,
    Tunnel,
    Lockdown,
    AppOnly,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Status {
    pub backend: String,
    pub mode: String,
    pub tunnel_chain_active: bool,
    pub tunnel_packet_count: u64,
    pub protoblock_active: bool,
    pub egress_guard_active: bool,
    pub ipv6_blocked: bool,
    pub forward_blocked: bool,
    pub app_tunnel_active: bool,
}

pub fn tor_uid() -> Result<u32> {
    crate::process::tor_user_ids().map(|(uid, _)| uid)
}

pub fn read_persisted_mode() -> FirewallMode {
    match fs::read_to_string(MODE_STATE_PATH).unwrap_or_default().trim() {
        "tunnel" => FirewallMode::Tunnel,
        "lockdown" => FirewallMode::Lockdown,
        "apponly" => FirewallMode::AppOnly,
        _ => FirewallMode::Off,
    }
}

fn write_persisted_mode(mode: FirewallMode) {
    let _ = fs::create_dir_all(RUN_DIR);
    match mode {
        FirewallMode::Off => {
            let _ = fs::remove_file(MODE_STATE_PATH);
        }
        FirewallMode::Tunnel => {
            let _ = fs::write(MODE_STATE_PATH, "tunnel\n");
        }
        FirewallMode::Lockdown => {
            let _ = fs::write(MODE_STATE_PATH, "lockdown\n");
        }
        FirewallMode::AppOnly => {
            let _ = fs::write(MODE_STATE_PATH, "apponly\n");
        }
    }
}

fn sanitize_iface(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 15 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Builds the atomic `nftables` ruleset for `table inet torjet`.
/// Used for both `Tunnel` and `Lockdown` modes.
pub fn build_nft_ruleset(
    uid: u32,
    cfg: &TorjetConfig,
    lockdown: bool,
    has_bypass_cgroup: bool,
    redirect_all_loopback_dns: bool,
) -> String {
    let mut s = String::with_capacity(2048);
    s.push_str("table inet torjet\n");
    s.push_str("delete table inet torjet\n");
    s.push_str("table inet torjet {\n");

    let ifaces: Vec<String> = cfg
        .firewall
        .bypass_interfaces
        .iter()
        .filter_map(|i| sanitize_iface(i))
        .collect();

    if !lockdown {
        s.push_str("    chain nat_output {\n");
        s.push_str("        type nat hook output priority dstnat; policy accept;\n");
        s.push_str(&format!("        meta skuid {uid} return\n"));
        for buid in &cfg.firewall.bypass_uids {
            s.push_str(&format!("        meta skuid {buid} return\n"));
        }
        s.push_str("        oifname \"lo\" return\n");
        if has_bypass_cgroup {
            s.push_str(&format!(
                "        socket cgroupv2 level 1 \"{CGROUP_BYPASS_NAME}\" return\n"
            ));
        }
        if !ifaces.is_empty() {
            let list = ifaces.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(", ");
            s.push_str(&format!("        oifname {{ {list} }} return\n"));
        }
        // 1) VirtualAddrNetwork (.onion) MUST be redirected before RFC1918 exemptions
        s.push_str(&format!(
            "        ip daddr {VIRTUAL_ADDR_NET} meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn counter redirect to :{TRANS_PORT}\n"
        ));
        // 2) DNS containment: catch systemd-resolved stub (127.0.0.53) and optionally 127.0.0.1
        if redirect_all_loopback_dns {
            s.push_str(&format!(
                "        ip daddr 127.0.0.1 udp dport 53 redirect to :{DNS_PORT}\n"
            ));
            s.push_str(&format!(
                "        ip daddr 127.0.0.1 tcp dport 53 redirect to :{DNS_PORT}\n"
            ));
        }
        s.push_str(&format!(
            "        ip daddr 127.0.0.53 udp dport 53 redirect to :{DNS_PORT}\n"
        ));
        s.push_str(&format!(
            "        ip daddr 127.0.0.53 tcp dport 53 redirect to :{DNS_PORT}\n"
        ));
        s.push_str("        ip daddr 127.0.0.0/8 return\n");
        // 3) Redirect all non-loopback IPv4 DNS (even to LAN routers like 192.168.1.1) before LAN return
        s.push_str(&format!(
            "        meta nfproto ipv4 udp dport 53 counter redirect to :{DNS_PORT}\n"
        ));
        s.push_str(&format!(
            "        meta nfproto ipv4 tcp dport 53 counter redirect to :{DNS_PORT}\n"
        ));
        // 4) Exempt local/private LAN networks unless strict block_lan is enabled
        if !cfg.firewall.block_lan {
            s.push_str("        ip daddr { 0.0.0.0/8, 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return\n");
        }
        // 5) Everything else IPv4 TCP SYN -> Tor TransPort
        s.push_str(&format!(
            "        meta nfproto ipv4 meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn counter redirect to :{TRANS_PORT}\n"
        ));
        s.push_str("    }\n\n");
    }

    s.push_str("    chain filter_output {\n");
    s.push_str("        type filter hook output priority filter; policy accept;\n");
    if !lockdown {
        s.push_str(&format!("        meta skuid {uid} counter return\n"));
        for buid in &cfg.firewall.bypass_uids {
            s.push_str(&format!("        meta skuid {buid} return\n"));
        }
        if has_bypass_cgroup {
            s.push_str(&format!(
                "        socket cgroupv2 level 1 \"{CGROUP_BYPASS_NAME}\" return\n"
            ));
        }
    }
    s.push_str("        oifname \"lo\" return\n");
    if !lockdown && !ifaces.is_empty() {
        let list = ifaces.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(", ");
        s.push_str(&format!("        oifname {{ {list} }} return\n"));
    }
    s.push_str("        ip daddr 127.0.0.0/8 return\n");
    s.push_str("        ip6 daddr ::1 return\n");

    if cfg.firewall.block_ipv6 || lockdown {
        s.push_str("        meta nfproto ipv6 counter reject with icmpv6 admin-prohibited\n");
    }

    // Critical: explicitly block unredirected .onion VirtualAddrNetwork before 10.0.0.0/8 return!
    s.push_str(&format!("        ip daddr {VIRTUAL_ADDR_NET} counter drop\n"));

    if lockdown {
        // In lockdown, never allow DNS to LAN routers either.
        s.push_str("        udp dport 53 counter drop\n");
        s.push_str("        tcp dport 53 counter drop\n");
    }

    if !cfg.firewall.block_lan {
        s.push_str("        ip daddr { 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } return\n");
    }

    if cfg.firewall.tcp_reset_on_reject && !lockdown {
        s.push_str("        meta l4proto tcp counter reject with tcp reset\n");
    } else {
        s.push_str("        meta l4proto tcp counter drop\n");
    }
    s.push_str("        counter drop\n");
    s.push_str("    }\n");

    if cfg.firewall.block_forward || lockdown {
        s.push_str("\n    chain filter_forward {\n");
        s.push_str("        type filter hook forward priority filter; policy accept;\n");
        if !lockdown && !ifaces.is_empty() {
            let list = ifaces.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(", ");
            s.push_str(&format!("        oifname {{ {list} }} return\n"));
            s.push_str(&format!("        iifname {{ {list} }} return\n"));
        }
        s.push_str("        counter drop\n");
        s.push_str("    }\n");
    }

    s.push_str("}\n");
    s
}

/// Builds the per-app cgroup v2 split-tunnel ruleset (`table inet torjet_apps`)
/// used by `torjet run <cmd>` when the global tunnel is OFF.
pub fn build_nft_app_ruleset(cfg: &TorjetConfig) -> String {
    let mut s = String::with_capacity(1536);
    let cg = format!("socket cgroupv2 level 1 \"{CGROUP_TUNNEL_NAME}\"");

    s.push_str("table inet torjet_apps\n");
    s.push_str("delete table inet torjet_apps\n");
    s.push_str("table inet torjet_apps {\n");

    s.push_str("    chain nat_output {\n");
    s.push_str("        type nat hook output priority dstnat; policy accept;\n");
    s.push_str(&format!("        {cg} oifname \"lo\" return\n"));
    s.push_str(&format!(
        "        {cg} ip daddr {VIRTUAL_ADDR_NET} meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn counter redirect to :{TRANS_PORT}\n"
    ));
    s.push_str(&format!(
        "        {cg} ip daddr 127.0.0.1 udp dport 53 redirect to :{DNS_PORT}\n"
    ));
    s.push_str(&format!(
        "        {cg} ip daddr 127.0.0.1 tcp dport 53 redirect to :{DNS_PORT}\n"
    ));
    s.push_str(&format!(
        "        {cg} ip daddr 127.0.0.53 udp dport 53 redirect to :{DNS_PORT}\n"
    ));
    s.push_str(&format!(
        "        {cg} ip daddr 127.0.0.53 tcp dport 53 redirect to :{DNS_PORT}\n"
    ));
    s.push_str(&format!("        {cg} ip daddr 127.0.0.0/8 return\n"));
    s.push_str(&format!(
        "        {cg} meta nfproto ipv4 udp dport 53 counter redirect to :{DNS_PORT}\n"
    ));
    s.push_str(&format!(
        "        {cg} meta nfproto ipv4 tcp dport 53 counter redirect to :{DNS_PORT}\n"
    ));
    if !cfg.firewall.block_lan {
        s.push_str(&format!(
            "        {cg} ip daddr {{ 0.0.0.0/8, 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }} return\n"
        ));
    }
    s.push_str(&format!(
        "        {cg} meta nfproto ipv4 meta l4proto tcp tcp flags & (fin | syn | rst | ack) == syn counter redirect to :{TRANS_PORT}\n"
    ));
    s.push_str("    }\n\n");

    s.push_str("    chain filter_output {\n");
    s.push_str("        type filter hook output priority filter; policy accept;\n");
    s.push_str(&format!("        {cg} oifname \"lo\" return\n"));
    s.push_str(&format!("        {cg} ip daddr 127.0.0.0/8 return\n"));
    s.push_str(&format!("        {cg} ip6 daddr ::1 return\n"));
    s.push_str(&format!(
        "        {cg} meta nfproto ipv6 counter reject with icmpv6 admin-prohibited\n"
    ));
    s.push_str(&format!(
        "        {cg} ip daddr {VIRTUAL_ADDR_NET} counter drop\n"
    ));
    if !cfg.firewall.block_lan {
        s.push_str(&format!(
            "        {cg} ip daddr {{ 10.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32 }} return\n"
        ));
    }
    s.push_str(&format!(
        "        {cg} meta l4proto tcp counter reject with tcp reset\n"
    ));
    s.push_str(&format!("        {cg} counter drop\n"));
    s.push_str("    }\n");
    s.push_str("}\n");
    s
}

fn apply_nft_script(script: &str) -> Result<()> {
    let nft = find_nft_bin();
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {nft}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output().with_context(|| format!("waiting for {nft}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!("nftables apply failed: {}", err.trim());
    }
    Ok(())
}

fn delete_nft_table(table: &str) {
    if !has_nft() {
        return;
    }
    let _ = Command::new(find_nft_bin())
        .args(["delete", "table", "inet", table])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Enables the global transparent tunnel using the configured backend (`nftables` preferred).
pub fn enable_tunnel(cfg: &TorjetConfig, redirect_all_loopback_dns: bool) -> Result<FirewallBackend> {
    let uid = tor_uid()?;
    let backend = FirewallBackend::resolve(&cfg.general.firewall_backend);
    let has_cgroups = crate::process::ensure_cgroup_dirs();

    // Clear any leftover rules from both backends before applying cleanly.
    teardown();

    match backend {
        FirewallBackend::Nftables => {
            let has_bypass_cg = has_cgroups && Path::new(CGROUP_BYPASS_DIR).exists();
            let script = build_nft_ruleset(uid, cfg, false, has_bypass_cg, redirect_all_loopback_dns);
            apply_nft_script(&script)?;
            write_persisted_mode(FirewallMode::Tunnel);
        }
        FirewallBackend::Iptables => {
            enable_iptables_tunnel(uid, cfg, false, redirect_all_loopback_dns)?;
            write_persisted_mode(FirewallMode::Tunnel);
        }
    }

    flush_stale_connections(cfg);
    Ok(backend)
}

/// Enables strict fail-closed network lockdown (drops all non-Tor egress, LAN DNS, IPv6, FORWARD).
pub fn enable_lockdown(cfg: &TorjetConfig) -> Result<FirewallBackend> {
    let uid = tor_uid().unwrap_or(0);
    let backend = FirewallBackend::resolve(&cfg.general.firewall_backend);
    teardown();

    match backend {
        FirewallBackend::Nftables => {
            let script = build_nft_ruleset(uid, cfg, true, false, false);
            apply_nft_script(&script)?;
            write_persisted_mode(FirewallMode::Lockdown);
        }
        FirewallBackend::Iptables => {
            enable_iptables_tunnel(uid, cfg, true, false)?;
            write_persisted_mode(FirewallMode::Lockdown);
        }
    }
    flush_stale_connections(cfg);
    Ok(backend)
}

/// Enables per-app kernel cgroup v2 transparent tunnel (`torjet run <cmd>`).
pub fn enable_app_tunnel(cfg: &TorjetConfig) -> Result<()> {
    if !has_nft() {
        bail!("per-app cgroup v2 split tunneling requires nftables (`nft`)");
    }
    if !crate::process::ensure_cgroup_dirs() || !Path::new(CGROUP_TUNNEL_DIR).exists() {
        bail!("cgroup v2 unified hierarchy is required at /sys/fs/cgroup");
    }
    let script = build_nft_app_ruleset(cfg);
    apply_nft_script(&script)?;
    if read_persisted_mode() == FirewallMode::Off {
        write_persisted_mode(FirewallMode::AppOnly);
    }
    Ok(())
}

pub fn disable_app_tunnel() {
    delete_nft_table("torjet_apps");
    if read_persisted_mode() == FirewallMode::AppOnly {
        write_persisted_mode(FirewallMode::Off);
    }
}

/// Removes all torjet firewall tables/chains cleanly across both `nftables` and `iptables`.
pub fn teardown() {
    delete_nft_table("torjet");
    delete_nft_table("torjet_apps");
    teardown_iptables();
    restore_ipv6_sysctl();
    // Clean up any legacy v0.5 snapshot files if left on disk.
    let _ = fs::remove_file("/run/torjet/iptables.v4.snapshot");
    let _ = fs::remove_file("/run/torjet/ip6tables.v6.snapshot");
    write_persisted_mode(FirewallMode::Off);
}

pub fn disconnect() {
    teardown();
}

/// Best-effort reset of pre-existing public TCP sockets not owned by Tor or
/// bypassed UIDs so clearnet connections fail fast and reconnect over Tor
/// without interrupting Tor's own guard/bridge sockets or LAN/Tailscale links.
fn flush_stale_connections(cfg: &TorjetConfig) {
    let tor_u = tor_uid().ok();
    let Ok(proc_tcp) = fs::read_to_string("/proc/net/tcp") else {
        return;
    };
    let mut targets: Vec<(String, u16, String, u16)> = Vec::new();
    for line in proc_tcp.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[3] != "01" {
            continue; // only ESTABLISHED (01)
        }
        let Ok(uid) = cols[7].parse::<u32>() else { continue };
        if Some(uid) == tor_u || cfg.firewall.bypass_uids.contains(&uid) {
            continue;
        }
        let Some((lip, lport)) = parse_proc_addr_v4(cols[1]) else { continue };
        let Some((rip, rport)) = parse_proc_addr_v4(cols[2]) else { continue };
        if rip.is_loopback() || rip.is_unspecified() || rip.is_link_local() || is_lan_v4(rip) {
            continue;
        }
        // Keep CGNAT 100.64/10 untouched if any bypass interface is configured (e.g. tailscale0).
        let oct = rip.octets();
        if !cfg.firewall.bypass_interfaces.is_empty() && oct[0] == 100 && (64..=127).contains(&oct[1]) {
            continue;
        }
        targets.push((lip.to_string(), lport, rip.to_string(), rport));
        if targets.len() >= 64 {
            break;
        }
    }
    for (lip, lport, rip, rport) in targets {
        let _ = Command::new("ss")
            .args([
                "-K",
                "src",
                &format!("{lip}:{lport}"),
                "dst",
                &format!("{rip}:{rport}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub(crate) fn parse_proc_addr_v4(hex_addr: &str) -> Option<(std::net::Ipv4Addr, u16)> {
    let (ip_hex, port_hex) = hex_addr.split_once(':')?;
    if ip_hex.len() != 8 {
        return None;
    }
    let raw_ip = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = std::net::Ipv4Addr::from(raw_ip.to_ne_bytes());
    Some((ip, port))
}

fn is_lan_v4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || o[0] >= 224
}

// -----------------------------------------------------------------------------
// Legacy iptables fallback (with all security & .onion fixes applied)
// -----------------------------------------------------------------------------

const IPV6_SYSCTL_BACKUP: &str = "/run/torjet/ipv6.sysctl.bak";
const IPV6_SYSCTL_KEYS: [(&str, &str); 2] = [
    ("all", "net.ipv6.conf.all.disable_ipv6"),
    ("default", "net.ipv6.conf.default.disable_ipv6"),
];

fn apply_iptables_restore(binary: &str, content: &str) -> Result<()> {
    let mut child = Command::new(binary)
        .arg("--noflush")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {binary}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin.write_all(content.as_bytes())?;
    }

    let output = child.wait_with_output().with_context(|| format!("waiting for {binary}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!("{binary} failed: {}", err.trim());
    }
    Ok(())
}

fn enable_iptables_tunnel(
    uid: u32,
    cfg: &TorjetConfig,
    lockdown: bool,
    redirect_all_loopback_dns: bool,
) -> Result<()> {
    let uid_s = uid.to_string();
    let ifaces: Vec<String> = cfg
        .firewall
        .bypass_interfaces
        .iter()
        .filter_map(|i| sanitize_iface(i))
        .collect();

    if !lockdown {
        let mut nat = String::with_capacity(1024);
        nat.push_str("*nat\n");
        nat.push_str(":TORJET_TRANS - [0:0]\n");
        nat.push_str(&format!("-A TORJET_TRANS -m owner --uid-owner {uid_s} -j RETURN\n"));
        for buid in &cfg.firewall.bypass_uids {
            nat.push_str(&format!("-A TORJET_TRANS -m owner --uid-owner {buid} -j RETURN\n"));
        }
        nat.push_str("-A TORJET_TRANS -o lo -j RETURN\n");
        for iface in &ifaces {
            nat.push_str(&format!("-A TORJET_TRANS -o {iface} -j RETURN\n"));
        }
        nat.push_str(&format!(
            "-A TORJET_TRANS -d {VIRTUAL_ADDR_NET} -p tcp --syn -j REDIRECT --to-ports {TRANS_PORT}\n"
        ));
        if redirect_all_loopback_dns {
            nat.push_str(&format!(
                "-A TORJET_TRANS -d 127.0.0.1 -p udp --dport 53 -j REDIRECT --to-ports {DNS_PORT}\n"
            ));
            nat.push_str(&format!(
                "-A TORJET_TRANS -d 127.0.0.1 -p tcp --dport 53 -j REDIRECT --to-ports {DNS_PORT}\n"
            ));
        }
        nat.push_str(&format!(
            "-A TORJET_TRANS -d 127.0.0.53 -p udp --dport 53 -j REDIRECT --to-ports {DNS_PORT}\n"
        ));
        nat.push_str(&format!(
            "-A TORJET_TRANS -d 127.0.0.53 -p tcp --dport 53 -j REDIRECT --to-ports {DNS_PORT}\n"
        ));
        nat.push_str("-A TORJET_TRANS -d 127.0.0.0/8 -j RETURN\n");
        nat.push_str(&format!(
            "-A TORJET_TRANS -p udp --dport 53 -j REDIRECT --to-ports {DNS_PORT}\n"
        ));
        nat.push_str(&format!(
            "-A TORJET_TRANS -p tcp --dport 53 -j REDIRECT --to-ports {DNS_PORT}\n"
        ));
        if !cfg.firewall.block_lan {
            for net in [
                "0.0.0.0/8",
                "10.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "224.0.0.0/4",
                "240.0.0.0/4",
            ] {
                nat.push_str(&format!("-A TORJET_TRANS -d {net} -j RETURN\n"));
            }
        }
        nat.push_str(&format!(
            "-A TORJET_TRANS -p tcp --syn -j REDIRECT --to-ports {TRANS_PORT}\n"
        ));
        nat.push_str("-I OUTPUT 1 -j TORJET_TRANS\n");
        nat.push_str("COMMIT\n");
        apply_iptables_restore("iptables-restore", &nat)?;
    }

    let mut filter = String::with_capacity(1024);
    filter.push_str("*filter\n");
    filter.push_str(":TORJET_PROTOBLOCK - [0:0]\n");
    filter.push_str(":TORJET_EGRESS - [0:0]\n");

    filter.push_str("-A TORJET_PROTOBLOCK -o lo -j RETURN\n");
    filter.push_str("-A TORJET_PROTOBLOCK -d 127.0.0.0/8 -j RETURN\n");
    if !lockdown {
        filter.push_str(&format!(
            "-A TORJET_PROTOBLOCK -m owner --uid-owner {uid_s} -j RETURN\n"
        ));
        for iface in &ifaces {
            filter.push_str(&format!("-A TORJET_PROTOBLOCK -o {iface} -j RETURN\n"));
        }
    }
    filter.push_str(&format!("-A TORJET_PROTOBLOCK -d {VIRTUAL_ADDR_NET} -j DROP\n"));
    if !cfg.firewall.block_lan {
        for net in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
        ] {
            filter.push_str(&format!("-A TORJET_PROTOBLOCK -d {net} -j RETURN\n"));
        }
    }
    filter.push_str("-A TORJET_PROTOBLOCK -p udp -j DROP\n");
    filter.push_str("-A TORJET_PROTOBLOCK -p icmp -j DROP\n");

    filter.push_str("-A TORJET_EGRESS -o lo -j RETURN\n");
    filter.push_str("-A TORJET_EGRESS -d 127.0.0.0/8 -j RETURN\n");
    if !lockdown {
        filter.push_str(&format!(
            "-A TORJET_EGRESS -m owner --uid-owner {uid_s} -j RETURN\n"
        ));
        for buid in &cfg.firewall.bypass_uids {
            filter.push_str(&format!("-A TORJET_EGRESS -m owner --uid-owner {buid} -j RETURN\n"));
        }
        for iface in &ifaces {
            filter.push_str(&format!("-A TORJET_EGRESS -o {iface} -j RETURN\n"));
        }
    }
    filter.push_str(&format!("-A TORJET_EGRESS -d {VIRTUAL_ADDR_NET} -j DROP\n"));
    if lockdown {
        filter.push_str("-A TORJET_EGRESS -p udp --dport 53 -j DROP\n");
        filter.push_str("-A TORJET_EGRESS -p tcp --dport 53 -j DROP\n");
    }
    if !cfg.firewall.block_lan {
        for net in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
        ] {
            filter.push_str(&format!("-A TORJET_EGRESS -d {net} -j RETURN\n"));
        }
    }
    if cfg.firewall.tcp_reset_on_reject && !lockdown {
        filter.push_str("-A TORJET_EGRESS -p tcp -j REJECT --reject-with tcp-reset\n");
    }
    filter.push_str("-A TORJET_EGRESS -j DROP\n");
    filter.push_str("-I OUTPUT 1 -j TORJET_PROTOBLOCK\n");
    filter.push_str("-I OUTPUT 2 -j TORJET_EGRESS\n");
    if cfg.firewall.block_forward || lockdown {
        filter.push_str(":TORJET_FORWARD - [0:0]\n");
        filter.push_str("-A TORJET_FORWARD -j DROP\n");
        filter.push_str("-I FORWARD 1 -j TORJET_FORWARD\n");
    }
    filter.push_str("COMMIT\n");
    apply_iptables_restore("iptables-restore", &filter)?;

    if cfg.firewall.block_ipv6 || lockdown {
        let mut v6 = String::with_capacity(512);
        v6.push_str("*filter\n");
        v6.push_str(":TORJET_IPV6BLOCK - [0:0]\n");
        if !lockdown {
            v6.push_str(&format!(
                "-A TORJET_IPV6BLOCK -m owner --uid-owner {uid_s} -j RETURN\n"
            ));
        }
        v6.push_str("-A TORJET_IPV6BLOCK -o lo -j RETURN\n");
        v6.push_str("-A TORJET_IPV6BLOCK -d ::1/128 -j RETURN\n");
        v6.push_str("-A TORJET_IPV6BLOCK -p tcp -j REJECT --reject-with tcp-reset\n");
        v6.push_str("-A TORJET_IPV6BLOCK -j REJECT\n");
        v6.push_str("-I OUTPUT 1 -j TORJET_IPV6BLOCK\n");
        if cfg.firewall.block_forward || lockdown {
            v6.push_str(":TORJET_IPV6FWD - [0:0]\n");
            v6.push_str("-A TORJET_IPV6FWD -j DROP\n");
            v6.push_str("-I FORWARD 1 -j TORJET_IPV6FWD\n");
        }
        v6.push_str("COMMIT\n");
        apply_iptables_restore("ip6tables-restore", &v6)?;
        save_ipv6_sysctl();
        let _ = Command::new("sysctl")
            .args(["-w", "net.ipv6.conf.all.disable_ipv6=1"])
            .output();
        let _ = Command::new("sysctl")
            .args(["-w", "net.ipv6.conf.default.disable_ipv6=1"])
            .output();
    }
    Ok(())
}

fn clear_chain_jumps(binary: &str, table: Option<&str>, hook: &str, chain: &str) {
    let mut args = Vec::new();
    if let Some(t) = table {
        args.extend(["-t", t]);
    }
    args.extend(["-D", hook, "-j", chain]);
    for _ in 0..16 {
        let Ok(out) = Command::new(binary).args(&args).output() else {
            break;
        };
        if !out.status.success() {
            break;
        }
    }
}

fn delete_iptables_chain(binary: &str, table: Option<&str>, hook: &str, chain: &str) {
    clear_chain_jumps(binary, table, hook, chain);
    let mut flush_args = Vec::new();
    let mut del_args = Vec::new();
    if let Some(t) = table {
        flush_args.extend(["-t", t]);
        del_args.extend(["-t", t]);
    }
    flush_args.extend(["-F", chain]);
    del_args.extend(["-X", chain]);
    let _ = Command::new(binary).args(&flush_args).output();
    let _ = Command::new(binary).args(&del_args).output();
}

fn teardown_iptables() {
    delete_iptables_chain("iptables", Some("nat"), "OUTPUT", "TORJET_TRANS");
    delete_iptables_chain("iptables", None, "OUTPUT", "TORJET_PROTOBLOCK");
    delete_iptables_chain("iptables", None, "OUTPUT", "TORJET_EGRESS");
    delete_iptables_chain("iptables", None, "FORWARD", "TORJET_FORWARD");
    delete_iptables_chain("ip6tables", None, "OUTPUT", "TORJET_IPV6BLOCK");
    delete_iptables_chain("ip6tables", None, "FORWARD", "TORJET_IPV6FWD");
}

fn save_ipv6_sysctl() {
    if Path::new(IPV6_SYSCTL_BACKUP).exists() {
        return;
    }
    let mut out = String::new();
    for (scope, _) in IPV6_SYSCTL_KEYS {
        if let Ok(v) = fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{scope}/disable_ipv6")) {
            out.push_str(&format!("{scope}={}\n", v.trim()));
        }
    }
    if !out.is_empty() {
        let _ = fs::create_dir_all(RUN_DIR);
        let _ = fs::write(IPV6_SYSCTL_BACKUP, out);
    }
}

fn restore_ipv6_sysctl() {
    let Ok(saved) = fs::read_to_string(IPV6_SYSCTL_BACKUP) else {
        return;
    };
    for line in saved.lines() {
        if let Some((scope, val)) = line.split_once('=') {
            if let Some((_, key)) = IPV6_SYSCTL_KEYS.iter().find(|(s, _)| *s == scope) {
                if val == "0" || val == "1" {
                    let _ = Command::new("sysctl")
                        .args(["-w", &format!("{key}={val}")])
                        .output();
                }
            }
        }
    }
    let _ = fs::remove_file(IPV6_SYSCTL_BACKUP);
}

// -----------------------------------------------------------------------------
// Live kernel status & diagnostics
// -----------------------------------------------------------------------------

fn nft_table_text(table: &str) -> Option<String> {
    if !has_nft() {
        return None;
    }
    let out = Command::new(find_nft_bin())
        .args(["list", "table", "inet", table])
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

fn parse_nft_redirect_packets(nft_text: &str) -> u64 {
    for line in nft_text.lines() {
        if line.contains(&format!("redirect to :{TRANS_PORT}")) && line.contains("packets ") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if let Some(pos) = parts.iter().position(|p| *p == "packets") {
                if let Some(val) = parts.get(pos + 1).and_then(|s| s.parse::<u64>().ok()) {
                    return val;
                }
            }
        }
    }
    0
}

fn chain_exists(table: Option<&str>, chain: &str) -> bool {
    let mut args = Vec::new();
    if let Some(t) = table {
        args.extend(["-t", t]);
    }
    args.extend(["-L", chain, "-n"]);
    Command::new("iptables")
        .args(&args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn output_jumps(table: Option<&str>, hook: &str, chain: &str, binary: &str) -> bool {
    let mut args = Vec::new();
    if let Some(t) = table {
        args.extend(["-t", t]);
    }
    args.extend(["-S", hook]);
    Command::new(binary)
        .args(&args)
        .output()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .any(|l| l.contains(&format!("-j {chain}")))
        })
        .unwrap_or(false)
}

fn nat_output_packet_count() -> u64 {
    let Ok(o) = Command::new("iptables")
        .args(["-t", "nat", "-L", "OUTPUT", "-n", "-v", "-x"])
        .output()
    else {
        return 0;
    };
    let text = String::from_utf8_lossy(&o.stdout);
    for line in text.lines() {
        if line.contains("TORJET_TRANS") {
            if let Some(pkts) = line.split_whitespace().next() {
                return pkts.parse().unwrap_or(0);
            }
        }
    }
    0
}

pub fn transparent_hook_active() -> bool {
    if let Some(nft) = nft_table_text("torjet") {
        return nft.contains("chain nat_output") && nft.contains(&format!("redirect to :{TRANS_PORT}"));
    }
    iptables_trans_active()
}

fn iptables_trans_active() -> bool {
    chain_exists(Some("nat"), "TORJET_TRANS")
        && output_jumps(Some("nat"), "OUTPUT", "TORJET_TRANS", "iptables")
}

fn iptables_proto_active() -> bool {
    chain_exists(None, "TORJET_PROTOBLOCK")
        && output_jumps(None, "OUTPUT", "TORJET_PROTOBLOCK", "iptables")
}

fn iptables_egress_active() -> bool {
    chain_exists(None, "TORJET_EGRESS") && output_jumps(None, "OUTPUT", "TORJET_EGRESS", "iptables")
}

fn iptables_ipv6_active() -> bool {
    Command::new("ip6tables")
        .args(["-L", "TORJET_IPV6BLOCK", "-n"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
        && output_jumps(None, "OUTPUT", "TORJET_IPV6BLOCK", "ip6tables")
}

pub fn current_status() -> Status {
    let app_tunnel_active = nft_table_text("torjet_apps").is_some();
    if let Some(nft) = nft_table_text("torjet") {
        let tunnel_chain_active =
            nft.contains("chain nat_output") && nft.contains(&format!("redirect to :{TRANS_PORT}"));
        let filter_active = nft.contains("chain filter_output");
        let forward_blocked = nft.contains("chain filter_forward");
        let ipv6_blocked = nft.contains("meta nfproto ipv6");
        let mode = if !tunnel_chain_active && filter_active {
            "lockdown"
        } else if tunnel_chain_active {
            "tunnel"
        } else {
            "off"
        };
        return Status {
            backend: "nftables".to_string(),
            mode: mode.to_string(),
            tunnel_chain_active,
            tunnel_packet_count: parse_nft_redirect_packets(&nft),
            protoblock_active: filter_active,
            egress_guard_active: filter_active,
            ipv6_blocked,
            forward_blocked,
            app_tunnel_active,
        };
    }

    let tunnel_chain_active = iptables_trans_active();
    let protoblock_active = iptables_proto_active();
    let egress_guard_active = iptables_egress_active();
    let ipv6_blocked = iptables_ipv6_active();
    let forward_blocked = output_jumps(None, "FORWARD", "TORJET_FORWARD", "iptables");
    let mode = if !tunnel_chain_active && egress_guard_active {
        "lockdown"
    } else if tunnel_chain_active {
        "tunnel"
    } else if app_tunnel_active {
        "apponly"
    } else {
        "off"
    };
    Status {
        backend: if has_nft() { "nftables (idle)" } else { "iptables" }.to_string(),
        mode: mode.to_string(),
        tunnel_chain_active,
        tunnel_packet_count: nat_output_packet_count(),
        protoblock_active,
        egress_guard_active,
        ipv6_blocked,
        forward_blocked,
        app_tunnel_active,
    }
}

pub fn get_torjet_trans_diagnostics() -> Vec<String> {
    if let Some(nft) = nft_table_text("torjet") {
        return nft
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
    }
    let mut diags = Vec::new();
    diags.push(format!("OUTPUT -> TORJET_TRANS packets: {}", nat_output_packet_count()));
    if let Ok(output) = Command::new("iptables")
        .args(["-t", "nat", "-L", "TORJET_TRANS", "-n", "-v", "-x"])
        .output()
    {
        if output.status.success() {
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with("Chain") && !trimmed.starts_with("pkts") {
                    diags.push(format!("rule: {trimmed}"));
                }
            }
        }
    }
    diags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_nft_ruleset_contains_onion_protection_and_forward_drop() {
        let cfg = TorjetConfig::default();
        let script = build_nft_ruleset(957, &cfg, false, true, false);
        assert!(script.contains("ip daddr 10.192.0.0/10 meta l4proto tcp"));
        assert!(script.contains("ip daddr 10.192.0.0/10 counter drop"));
        assert!(script.contains("oifname { \"tailscale0\" } return"));
        assert!(!script.contains("100.64.0.0/10"));
        assert!(script.contains("chain filter_forward"));
        assert!(script.contains("socket cgroupv2 level 1 \"torjet-bypass\" return"));
    }

    #[test]
    fn test_build_nft_ruleset_lockdown_blocks_lan_dns_and_no_nat() {
        let cfg = TorjetConfig::default();
        let script = build_nft_ruleset(957, &cfg, true, false, false);
        assert!(!script.contains("chain nat_output"));
        assert!(script.contains("udp dport 53 counter drop"));
        assert!(script.contains("tcp dport 53 counter drop"));
        assert!(script.contains("meta nfproto ipv6 counter reject"));
    }

    #[test]
    fn test_nft_script_accepted_by_kernel_unshare_if_available() {
        if !has_nft() {
            return;
        }
        let cfg = TorjetConfig::default();
        for lockdown in [false, true] {
            let script = build_nft_ruleset(0, &cfg, lockdown, false, lockdown);
            let cmd = format!(
                "ip link set lo up && {} -f - <<'EOF'\n{}\nEOF",
                find_nft_bin(),
                script
            );
            if let Ok(out) = Command::new("unshare").args(["-Urn", "bash", "-c", &cmd]).output() {
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr);
                    if !err.contains("unshare failed") && !err.contains("Operation not permitted") {
                        panic!("nft rejected ruleset (lockdown={lockdown}): {err}");
                    }
                }
            }
        }

        // Verify per-app cgroupv2 ruleset syntax using existing root cgroup leaf (`user.slice`)
        if Path::new("/sys/fs/cgroup/user.slice").exists() {
            let app_script = build_nft_app_ruleset(&cfg).replace(CGROUP_TUNNEL_NAME, "user.slice");
            let cmd = format!(
                "ip link set lo up && {} -f - <<'EOF'\n{}\nEOF",
                find_nft_bin(),
                app_script
            );
            if let Ok(out) = Command::new("unshare").args(["-Urn", "bash", "-c", &cmd]).output() {
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr);
                    if !err.contains("unshare failed") && !err.contains("Operation not permitted") {
                        panic!("nft rejected app cgroup ruleset: {err}");
                    }
                }
            }
        }
    }
}
