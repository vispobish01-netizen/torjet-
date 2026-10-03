//! iptables rules for the transparent tunnel.
//!
//! Core invariant: the ONLY thing exempted from redirection/blocking is
//! outbound traffic owned by the `torjet-tor` uid. Root is explicitly NOT
//! exempted — everything on the box, including root, gets forced through
//! the tunnel while it's active.

use anyhow::{bail, Context, Result};
use std::process::Command;

use crate::paths::{DNS_PORT, TOR_USER, TRANS_PORT, VIRTUAL_ADDR_NET};

fn trans_port_rule() -> String {
    format!("--to-ports {TRANS_PORT}")
}

fn run(cmd: &str, args: &[&str]) -> Result<()> {
    // Deliberately use `.output()`, not `.status()` — `.status()` inherits
    // the child's stdout/stderr, which writes straight onto the real
    // terminal and corrupts the TUI's alternate screen. Capturing it here
    // keeps every byte of subprocess output off the display.
    let output = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("spawning `{cmd}`"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("`{cmd} {}` exited with {}: {}", args.join(" "), output.status, stderr.trim());
    }
    Ok(())
}

/// Best-effort, ignores failure (used for teardown / idempotent flush of
/// rules that may not exist yet). Output is still captured (never
/// inherited) so a missing chain on first run doesn't print
/// "iptables: No chain/target/match by that name" onto the TUI.
fn run_ignore(cmd: &str, args: &[&str]) {
    let _ = Command::new(cmd).args(args).output();
}

fn apply_iptables_restore(binary: &str, content: &str) -> Result<()> {
    let mut child = Command::new(binary)
        .arg("--noflush")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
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

pub fn tor_uid() -> Result<u32> {
    let output = Command::new("id")
        .args(["-u", TOR_USER])
        .output()
        .context("looking up torjet-tor uid")?;
    if !output.status.success() {
        bail!("user `{TOR_USER}` does not exist — run the installer first");
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .context("parsing torjet-tor uid")
}

/// Flush the transparent-redirect (nat table) rules from a previous run.
/// Safe to call even if nothing is set.
pub fn teardown() {
    run_ignore("iptables", &["-t", "nat", "-F", "TORJET_TRANS"]);
    run_ignore("iptables", &["-t", "nat", "-D", "OUTPUT", "-j", "TORJET_TRANS"]);
    run_ignore("iptables", &["-t", "nat", "-X", "TORJET_TRANS"]);
    disable_protocol_block();
    disable_egress_guard();
}

/// Non-DNS UDP and ICMP can't be transparently proxied through Tor at
/// all (no TransPort/SOCKS support for arbitrary UDP), so left alone
/// they leave the box in the clear whenever the tunnel is on — this is
/// what actually blocks that leak. It MUST live in the filter table:
/// iptables refuses `DROP` in the nat table outright ("The nat table is
/// not intended for filtering") and errors out, which previously made
/// `enable_transparent_proxy` abort before it ever reached the line
/// that hooks the redirect chain into OUTPUT — i.e. this exact mistake
/// is what silently broke the entire tunnel. Matches how established
/// reference scripts (kalitorify, torsh) do it: filter table, not nat.
pub fn enable_protocol_block() -> Result<()> {
    let uid = tor_uid()?.to_string();

    let mut script = String::with_capacity(1024);
    script.push_str("*filter\n");
    script.push_str(":TORJET_PROTOBLOCK - [0:0]\n");
    script.push_str("-A TORJET_PROTOBLOCK -o lo -j ACCEPT\n");
    script.push_str("-A TORJET_PROTOBLOCK -d 127.0.0.0/8 -j ACCEPT\n");
    for net in ["10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"] {
        script.push_str(&format!("-A TORJET_PROTOBLOCK -d {net} -j ACCEPT\n"));
    }
    script.push_str(&format!("-A TORJET_PROTOBLOCK -m owner --uid-owner {uid} -j ACCEPT\n"));
    script.push_str("-A TORJET_PROTOBLOCK -p udp -j DROP\n");
    script.push_str("-A TORJET_PROTOBLOCK -p icmp -j DROP\n");
    script.push_str("-I OUTPUT 1 -j TORJET_PROTOBLOCK\n");
    script.push_str("COMMIT\n");

    if apply_iptables_restore("iptables-restore", &script).is_ok() {
        return Ok(());
    }

    run_ignore("iptables", &["-D", "OUTPUT", "-j", "TORJET_PROTOBLOCK"]);
    run_ignore("iptables", &["-F", "TORJET_PROTOBLOCK"]);
    run_ignore("iptables", &["-X", "TORJET_PROTOBLOCK"]);

    run("iptables", &["-N", "TORJET_PROTOBLOCK"])?;
    run("iptables", &["-A", "TORJET_PROTOBLOCK", "-o", "lo", "-j", "ACCEPT"])?;
    run("iptables", &["-A", "TORJET_PROTOBLOCK", "-d", "127.0.0.0/8", "-j", "ACCEPT"])?;

    // Preserve local/LAN traffic first.
    for net in ["10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"] {
        run("iptables", &["-A", "TORJET_PROTOBLOCK", "-d", net, "-j", "ACCEPT"])?;
    }

    run("iptables", &["-A", "TORJET_PROTOBLOCK", "-m", "owner", "--uid-owner", &uid, "-j", "ACCEPT"])?;
    run("iptables", &["-A", "TORJET_PROTOBLOCK", "-p", "udp", "-j", "DROP"])?;
    run("iptables", &["-A", "TORJET_PROTOBLOCK", "-p", "icmp", "-j", "DROP"])?;

    run_ignore("iptables", &["-D", "OUTPUT", "-j", "TORJET_PROTOBLOCK"]);
    run("iptables", &["-I", "OUTPUT", "1", "-j", "TORJET_PROTOBLOCK"])?;
    Ok(())
}

pub fn disable_protocol_block() {
    run_ignore("iptables", &["-D", "OUTPUT", "-j", "TORJET_PROTOBLOCK"]);
    run_ignore("iptables", &["-F", "TORJET_PROTOBLOCK"]);
    run_ignore("iptables", &["-X", "TORJET_PROTOBLOCK"]);
}


/// Fail-closed egress guard for public TCP. This is not a user-facing
/// "kill switch": it is part of transparent mode's leak prevention. After
/// NAT REDIRECT, proxied connections have a loopback destination and pass;
/// Tor's own TCP is allowed by UID. If REDIRECT ever fails, the original
/// public TCP packet is dropped rather than exposing the real public IP.
pub fn enable_egress_guard() -> Result<()> {
    let uid = tor_uid()?.to_string();

    let mut script = String::with_capacity(1024);
    script.push_str("*filter\n");
    script.push_str(":TORJET_EGRESS - [0:0]\n");
    script.push_str("-A TORJET_EGRESS -o lo -j ACCEPT\n");
    script.push_str("-A TORJET_EGRESS -d 127.0.0.0/8 -j ACCEPT\n");
    script.push_str(&format!("-A TORJET_EGRESS -m owner --uid-owner {uid} -j ACCEPT\n"));
    for net in ["10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"] {
        script.push_str(&format!("-A TORJET_EGRESS -d {net} -j ACCEPT\n"));
    }
    script.push_str("-A TORJET_EGRESS -p udp -j DROP\n");
    script.push_str("-A TORJET_EGRESS -p icmp -j DROP\n");
    script.push_str("-A TORJET_EGRESS -p tcp -j DROP\n");
    script.push_str("-A TORJET_EGRESS -j DROP\n");
    script.push_str("-I OUTPUT 1 -j TORJET_EGRESS\n");
    script.push_str("COMMIT\n");

    if apply_iptables_restore("iptables-restore", &script).is_ok() {
        return Ok(());
    }

    run_ignore("iptables", &["-D", "OUTPUT", "-j", "TORJET_EGRESS"]);
    run_ignore("iptables", &["-F", "TORJET_EGRESS"]);
    run_ignore("iptables", &["-X", "TORJET_EGRESS"]);
    run("iptables", &["-N", "TORJET_EGRESS"])?;
    run("iptables", &["-A", "TORJET_EGRESS", "-o", "lo", "-j", "ACCEPT"])?;
    run("iptables", &["-A", "TORJET_EGRESS", "-d", "127.0.0.0/8", "-j", "ACCEPT"])?;
    run("iptables", &["-A", "TORJET_EGRESS", "-m", "owner", "--uid-owner", &uid, "-j", "ACCEPT"])?;
    for net in ["10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"] {
        run("iptables", &["-A", "TORJET_EGRESS", "-d", net, "-j", "ACCEPT"])?;
    }
    run("iptables", &["-A", "TORJET_EGRESS", "-p", "udp", "-j", "DROP"])?;
    run("iptables", &["-A", "TORJET_EGRESS", "-p", "icmp", "-j", "DROP"])?;
    run("iptables", &["-A", "TORJET_EGRESS", "-p", "tcp", "-j", "DROP"])?;
    run("iptables", &["-A", "TORJET_EGRESS", "-j", "DROP"])?;
    run("iptables", &["-I", "OUTPUT", "1", "-j", "TORJET_EGRESS"])?;
    Ok(())
}

pub fn disable_egress_guard() {
    run_ignore("iptables", &["-D", "OUTPUT", "-j", "TORJET_EGRESS"]);
    run_ignore("iptables", &["-F", "TORJET_EGRESS"]);
    run_ignore("iptables", &["-X", "TORJET_EGRESS"]);
}

pub fn egress_guard_active() -> bool {
    chain_exists(None, "TORJET_EGRESS") && output_jumps(None, "TORJET_EGRESS", "iptables")
}

/// Redirect all TCP + DNS traffic (except the tor uid itself and loopback)
/// into Tor's TransPort/DNSPort. This is the "tunnel" toggle.
pub fn enable_transparent_proxy() -> Result<()> {
    let uid = tor_uid()?.to_string();

    teardown();

    // Fast atomic path via iptables-restore
    let mut script = String::with_capacity(1024);
    script.push_str("*nat\n");
    script.push_str(":TORJET_TRANS - [0:0]\n");
    script.push_str(&format!("-A TORJET_TRANS -m owner --uid-owner {uid} -j RETURN\n"));
    script.push_str("-A TORJET_TRANS -o lo -j RETURN\n");
    script.push_str("-A TORJET_TRANS -d 127.0.0.0/8 -j RETURN\n");
    script.push_str(&format!("-A TORJET_TRANS -p udp --dport 53 -j REDIRECT --to-ports {DNS_PORT}\n"));
    script.push_str(&format!("-A TORJET_TRANS -p tcp --dport 53 -j REDIRECT --to-ports {DNS_PORT}\n"));
    script.push_str(&format!("-A TORJET_TRANS -d {VIRTUAL_ADDR_NET} -p tcp --syn -j REDIRECT --to-ports {TRANS_PORT}\n"));
    for net in ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
                "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"] {
        script.push_str(&format!("-A TORJET_TRANS -d {net} -j RETURN\n"));
    }
    script.push_str(&format!("-A TORJET_TRANS -p tcp --syn -j REDIRECT --to-ports {TRANS_PORT}\n"));
    script.push_str("-A OUTPUT -j TORJET_TRANS\n");
    script.push_str("COMMIT\n");

    if apply_iptables_restore("iptables-restore", &script).is_ok() {
        return Ok(());
    }

    run("iptables", &["-t", "nat", "-N", "TORJET_TRANS"])?;

    // Don't touch traffic that belongs to Tor itself.
    run(
        "iptables",
        &["-t", "nat", "-A", "TORJET_TRANS", "-m", "owner", "--uid-owner", &uid, "-j", "RETURN"],
    )?;
    // Never redirect loopback (interface AND destination match — see the
    // iptables-legacy/nft note in enable_protocol_block()). torjet's own
    // 127.0.0.1:53 forwarder relies on this to reach Tor's DNSPort.
    run("iptables", &["-t", "nat", "-A", "TORJET_TRANS", "-o", "lo", "-j", "RETURN"])?;
    run("iptables", &["-t", "nat", "-A", "TORJET_TRANS", "-d", "127.0.0.0/8", "-j", "RETURN"])?;

    // BUG FIX (DNS leak): DNS must be redirected BEFORE the private-range
    // exemptions below. It used to come after them, so any DNS query sent
    // to a LAN resolver (the router at 192.168.x.x — exactly what
    // NetworkManager/DHCP puts back into resolv.conf on a renew, or what
    // an app with a hard-coded LAN DNS uses) matched the `-d 192.168.0.0/16
    // -j RETURN` rule first and went out in the clear, bypassing Tor.
    run("iptables", &["-t", "nat", "-A", "TORJET_TRANS", "-p", "udp",
        "--dport", "53", "-j", "REDIRECT", "--to-ports", &DNS_PORT.to_string()])?;
    run("iptables", &["-t", "nat", "-A", "TORJET_TRANS", "-p", "tcp",
        "--dport", "53", "-j", "REDIRECT", "--to-ports", &DNS_PORT.to_string()])?;

    // BUG FIX (.onion broken): torrc's AutomapHostsOnResolve hands apps a
    // fake address from VirtualAddrNetwork (10.192.0.0/10) for .onion
    // names, and the app then connects to that address. 10.192.0.0/10 lies
    // inside 10.0.0.0/8, so the private-range RETURN below swallowed those
    // connections: they were never sent to the TransPort, Tor never saw
    // them, and every .onion site failed. This has to be redirected first.
    run("iptables", &["-t", "nat", "-A", "TORJET_TRANS", "-d", VIRTUAL_ADDR_NET,
        "-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", &TRANS_PORT.to_string()])?;

    // Leave local/private destinations alone (LAN, multicast, etc).
    for net in ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
                "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"] {
        run("iptables", &["-t", "nat", "-A", "TORJET_TRANS", "-d", net, "-j", "RETURN"])?;
    }

    // Everything else TCP -> Tor's TransPort.
    run("iptables", &["-t", "nat", "-A", "TORJET_TRANS", "-p", "tcp",
        "--syn", "-j", "REDIRECT", "--to-ports", &TRANS_PORT.to_string()])?;

    run("iptables", &["-t", "nat", "-A", "OUTPUT", "-j", "TORJET_TRANS"])?;

    Ok(())
}

/// IPv6 leak block: none of the redirect rules above touch `ip6tables`
/// at all, so on a dual-stack machine every one of them is a total
/// no-op for IPv6 — the transparent redirect doesn't catch it. Tor's
/// TransPort here isn't set up to proxy IPv6 destinations, so the only
/// safe option is to kill outbound IPv6 outright (except loopback and
/// Tor's own uid) rather than let it leak out unencrypted and
/// un-tunneled.
pub fn enable_ipv6_block() -> Result<()> {
    let uid = tor_uid()?.to_string();

    let mut script = String::with_capacity(512);
    script.push_str("*filter\n");
    script.push_str(":TORJET_IPV6BLOCK - [0:0]\n");
    script.push_str(&format!("-A TORJET_IPV6BLOCK -m owner --uid-owner {uid} -j ACCEPT\n"));
    script.push_str("-A TORJET_IPV6BLOCK -o lo -j ACCEPT\n");
    script.push_str("-A TORJET_IPV6BLOCK -p tcp -j REJECT --reject-with tcp-reset\n");
    script.push_str("-A TORJET_IPV6BLOCK -j REJECT\n");
    script.push_str("-I OUTPUT 1 -j TORJET_IPV6BLOCK\n");
    script.push_str("COMMIT\n");

    if apply_iptables_restore("ip6tables-restore", &script).is_ok() {
        save_ipv6_sysctl();
        run_ignore("sysctl", &["-w", "net.ipv6.conf.all.disable_ipv6=1"]);
        run_ignore("sysctl", &["-w", "net.ipv6.conf.default.disable_ipv6=1"]);
        return Ok(());
    }

    run_ignore("ip6tables", &["-D", "OUTPUT", "-j", "TORJET_IPV6BLOCK"]);
    run_ignore("ip6tables", &["-F", "TORJET_IPV6BLOCK"]);
    run_ignore("ip6tables", &["-X", "TORJET_IPV6BLOCK"]);

    run("ip6tables", &["-N", "TORJET_IPV6BLOCK"])?;
    run("ip6tables", &["-A", "TORJET_IPV6BLOCK", "-m", "owner", "--uid-owner", &uid, "-j", "ACCEPT"])?;
    run("ip6tables", &["-A", "TORJET_IPV6BLOCK", "-o", "lo", "-j", "ACCEPT"])?;
    run("ip6tables", &["-A", "TORJET_IPV6BLOCK", "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])?;
    run("ip6tables", &["-A", "TORJET_IPV6BLOCK", "-j", "REJECT"])?;

    run("ip6tables", &["-I", "OUTPUT", "1", "-j", "TORJET_IPV6BLOCK"])?;

    save_ipv6_sysctl();
    run_ignore("sysctl", &["-w", "net.ipv6.conf.all.disable_ipv6=1"]);
    run_ignore("sysctl", &["-w", "net.ipv6.conf.default.disable_ipv6=1"]);

    Ok(())
}

const IPV6_SYSCTL_BACKUP: &str = "/run/torjet/ipv6.sysctl.bak";
const IPV6_SYSCTL_KEYS: [(&str, &str); 2] = [
    ("all", "net.ipv6.conf.all.disable_ipv6"),
    ("default", "net.ipv6.conf.default.disable_ipv6"),
];

/// Remember the user's own `disable_ipv6` values before we force them to 1.
/// Only saves once, so a re-enable never overwrites the real original with
/// our own "1".
fn save_ipv6_sysctl() {
    if std::path::Path::new(IPV6_SYSCTL_BACKUP).exists() {
        return;
    }
    let mut out = String::new();
    for (scope, _) in IPV6_SYSCTL_KEYS {
        if let Ok(v) = std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{scope}/disable_ipv6")) {
            out.push_str(&format!("{scope}={}\n", v.trim()));
        }
    }
    if !out.is_empty() {
        let _ = std::fs::create_dir_all("/run/torjet");
        let _ = std::fs::write(IPV6_SYSCTL_BACKUP, out);
    }
}

fn restore_ipv6_sysctl() {
    let Ok(saved) = std::fs::read_to_string(IPV6_SYSCTL_BACKUP) else { return };
    for line in saved.lines() {
        if let Some((scope, val)) = line.split_once('=') {
            if let Some((_, key)) = IPV6_SYSCTL_KEYS.iter().find(|(s, _)| *s == scope) {
                if val == "0" || val == "1" {
                    run_ignore("sysctl", &["-w", &format!("{key}={val}")]);
                }
            }
        }
    }
    let _ = std::fs::remove_file(IPV6_SYSCTL_BACKUP);
}

pub fn disable_ipv6_block() {
    run_ignore("ip6tables", &["-D", "OUTPUT", "-j", "TORJET_IPV6BLOCK"]);
    run_ignore("ip6tables", &["-F", "TORJET_IPV6BLOCK"]);
    run_ignore("ip6tables", &["-X", "TORJET_IPV6BLOCK"]);
    // BUG FIX: this used to force disable_ipv6=0 unconditionally, which
    // switched IPv6 ON for anyone who had deliberately turned it off
    // (and did so even on `torjet recover` when torjet never touched it).
    // Now puts back exactly what we found, and only if we changed it.
    restore_ipv6_sysctl();
}

/// Full restore: drop every rule torjet ever added (transparent
/// redirect, protocol block, IPv6 block). Used by `torjet disconnect`
/// and on quitting the TUI.
pub fn disconnect() {
    teardown();
    disable_ipv6_block();
    restore_full_snapshot();
}

const SNAPSHOT_V4: &str = "/run/torjet/iptables.v4.snapshot";
const SNAPSHOT_V6: &str = "/run/torjet/ip6tables.v6.snapshot";

/// Snapshot the FULL current iptables/ip6tables ruleset before torjet
/// touches anything — not just our own chains. A targeted `-D`/`-F`/`-X`
/// teardown of our own chains (what the rest of this module does) is
/// normally enough, but if something goes wrong partway through (a
/// crash, an unexpected rule interaction, manual `iptables` use while
/// torjet is running), this snapshot is the actual ground truth to fall
/// back to. Only snapshots once — a second call while a snapshot already
/// exists is a no-op, so it never overwrites the real pre-torjet state
/// with a mid-session one.
pub fn snapshot_full_ruleset() {
    let _ = std::fs::create_dir_all("/run/torjet");
    if !std::path::Path::new(SNAPSHOT_V4).exists() {
        if let Ok(output) = Command::new("iptables-save").output() {
            let _ = std::fs::write(SNAPSHOT_V4, strip_torjet_rules(&output.stdout));
        }
    }
    if !std::path::Path::new(SNAPSHOT_V6).exists() {
        if let Ok(output) = Command::new("ip6tables-save").output() {
            let _ = std::fs::write(SNAPSHOT_V6, strip_torjet_rules(&output.stdout));
        }
    }
}

/// BUG FIX: the snapshot is supposed to be the *pre-torjet* firewall, but
/// it used to be a raw `iptables-save` dump. If torjet's own chains were
/// already loaded when it ran (leftover from a crash, or `torjet lockdown`
/// run beforehand), they got baked into the "clean" snapshot, and
/// disconnect()'s restore then re-installed the fail-closed egress guard —
/// i.e. quitting torjet (or `torjet recover`) put the network right back
/// into lockdown. Every chain declaration, jump and rule of ours contains
/// the `TORJET_` prefix, so dropping those lines is exact.
fn strip_torjet_rules(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .lines()
        .filter(|l| !l.contains("TORJET_"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

/// Forget any snapshot from an earlier session. Called once at TUI
/// startup, after leftover torjet rules have been cleared, so the next
/// snapshot reflects the firewall as it is *now* rather than as it was
/// whenever some earlier crashed session happened to save it.
pub fn discard_snapshot() {
    let _ = std::fs::remove_file(SNAPSHOT_V4);
    let _ = std::fs::remove_file(SNAPSHOT_V6);
}

/// Restore from the pre-torjet snapshot (if one exists) and remove it.
/// Best-effort, always safe to call — a missing snapshot just means
/// there was nothing to restore (e.g. `torjet disconnect` run twice).
pub fn restore_full_snapshot() {
    if let Ok(saved) = std::fs::read(SNAPSHOT_V4) {
        if let Ok(mut child) = Command::new("iptables-restore")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let _ = stdin.write_all(&saved);
            }
            let _ = child.wait();
        }
        let _ = std::fs::remove_file(SNAPSHOT_V4);
    }
    if let Ok(saved) = std::fs::read(SNAPSHOT_V6) {
        if let Ok(mut child) = Command::new("ip6tables-restore")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                use std::io::Write;
                let _ = stdin.write_all(&saved);
            }
            let _ = child.wait();
        }
        let _ = std::fs::remove_file(SNAPSHOT_V6);
    }
}

/// `torjet status` / `torjet recover` support: what's actually active
/// right now, read directly from the kernel, not from our own in-memory
/// state (which can't tell you the truth if a previous run crashed).
pub struct Status {
    pub tunnel_chain_active: bool,
    pub tunnel_packet_count: u64,
    pub protoblock_active: bool,
    pub egress_guard_active: bool,
    pub ipv6_blocked: bool,
    pub snapshot_present: bool,
}

/// NOTE: `-n` is not optional here. Without it, `iptables -L` performs a
/// reverse-DNS lookup for every IP and a service-name lookup for every
/// port in the chain before it returns. That's the real cause of the TUI
/// freezing while toggling the tunnel: this function (via
/// transparent_hook_active()/protocol_block_active(), called from
/// current_status() inside toggle_tunnel()) runs exactly while
/// resolv.conf is being swapped and the DNS forwarder is starting/
/// stopping — i.e. exactly when DNS resolution is most likely to be
/// unavailable or misrouted, so each unresolved lookup sits at its
/// resolver timeout instead of returning immediately. `-n` disables all
/// of that and makes this a pure kernel-table read with no network I/O.
fn chain_exists(table: Option<&str>, chain: &str) -> bool {
    let mut args = vec![];
    if let Some(t) = table {
        args.push("-t");
        args.push(t);
    }
    args.push("-L");
    args.push(chain);
    args.push("-n");
    Command::new("iptables").args(&args).output().map(|o| o.status.success()).unwrap_or(false)
}

fn nat_output_packet_count() -> u64 {
    let output = match Command::new("iptables").args(["-t", "nat", "-L", "OUTPUT", "-n", "-v", "-x"]).output() {
        Ok(o) => o,
        Err(_) => return 0,
    };
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if line.contains("TORJET_TRANS") {
            if let Some(pkts) = line.split_whitespace().next() {
                return pkts.parse().unwrap_or(0);
            }
        }
    }
    0
}

fn chain_rule_exists(table: Option<&str>, chain: &str, needle: &str) -> bool {
    let mut args: Vec<&str> = Vec::new();
    if let Some(t) = table { args.extend(["-t", t]); }
    args.extend(["-S", chain]);
    Command::new("iptables").args(&args).output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains(needle))
        .unwrap_or(false)
}

fn output_jumps(table: Option<&str>, chain: &str, binary: &str) -> bool {
    let mut args: Vec<&str> = Vec::new();
    if let Some(t) = table { args.extend(["-t", t]); }
    args.extend(["-S", "OUTPUT"]);
    Command::new(binary).args(&args).output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).lines().any(|l| l.contains(&format!("-j {chain}"))))
        .unwrap_or(false)
}

pub fn transparent_hook_active() -> bool {
    chain_exists(Some("nat"), "TORJET_TRANS") && output_jumps(Some("nat"), "TORJET_TRANS", "iptables")
        && chain_rule_exists(Some("nat"), "TORJET_TRANS", &trans_port_rule())
}

pub fn protocol_block_active() -> bool {
    chain_exists(None, "TORJET_PROTOBLOCK") && output_jumps(None, "TORJET_PROTOBLOCK", "iptables")
        && chain_rule_exists(None, "TORJET_PROTOBLOCK", "-p udp")
        && chain_rule_exists(None, "TORJET_PROTOBLOCK", "-p icmp")
}

/// See the `-n` note on chain_exists() — same reasoning applies here.
pub fn ipv6_block_active() -> bool {
    Command::new("ip6tables").args(["-L", "TORJET_IPV6BLOCK", "-n"]).output().map(|o| o.status.success()).unwrap_or(false)
        && output_jumps(None, "TORJET_IPV6BLOCK", "ip6tables")
}


#[allow(dead_code)]
pub fn tunnel_protection_active() -> bool {
    transparent_hook_active()
        && protocol_block_active()
        && ipv6_block_active()
        && egress_guard_active()
}

pub fn current_status() -> Status {
    Status {
        tunnel_chain_active: transparent_hook_active(),
        tunnel_packet_count: nat_output_packet_count(),
        protoblock_active: protocol_block_active(),
        egress_guard_active: egress_guard_active(),
        ipv6_blocked: ipv6_block_active(),
        snapshot_present: std::path::Path::new(SNAPSHOT_V4).exists(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_torjet_rules() {
        let sample = b"*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:TORJET_EGRESS - [0:0]\n-A OUTPUT -j TORJET_EGRESS\n-A OUTPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n";
        let cleaned = strip_torjet_rules(sample);
        assert!(!cleaned.contains("TORJET_EGRESS"));
        assert!(cleaned.contains(":INPUT ACCEPT"));
        assert!(cleaned.contains(":OUTPUT ACCEPT"));
        assert!(cleaned.contains("-A OUTPUT -p tcp --dport 22 -j ACCEPT"));
    }
}