use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Instant;

use crate::{dns, health, ipcheck, network, paths, process, torrc, control};

pub fn disconnect() -> Result<()> {
    println!("{}", "Restoring normal network routing...".cyan());
    network::disconnect();
    crate::dns::restore_resolv_conf();
    println!("{}", "✓ torjet rules removed — traffic is direct again.".green());
    Ok(())
}

pub fn edit() -> Result<()> {
    torrc::ensure_exists()?;
    let editor = std::env::var("EDITOR").unwrap_or_else(|_| "nano".to_string());
    let status = std::process::Command::new(&editor)
        .arg(paths::TORRC_PATH)
        .status()?;
    if !status.success() {
        println!("{}", format!("{editor} exited with {status}").yellow());
    }
    Ok(())
}

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

pub fn probe_bridge_reachability(addr_str: &str, timeout: Duration) -> Result<u128, String> {
    let addrs: Vec<SocketAddr> = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("resolve failed: {e}"))?
        .collect();

    if addrs.is_empty() {
        return Err("no address resolved".to_string());
    }

    let start = Instant::now();
    let stream = TcpStream::connect_timeout(&addrs[0], timeout)
        .map_err(|e| format!("{e}"))?;
    drop(stream);
    Ok(start.elapsed().as_millis())
}

pub fn bridge_test() -> Result<()> {
    let bridges = torrc::parse_bridges()?;
    if bridges.is_empty() {
        println!("{}", "No Bridge lines found in torrc.".yellow());
        return Ok(());
    }
    println!("{}", format!("Testing {} bridge(s) concurrently...\n", bridges.len()).cyan());

    let results: Vec<(&torrc::BridgeLine, Result<u128, String>)> = std::thread::scope(|s| {
        let handles: Vec<_> = bridges
            .iter()
            .map(|b| {
                s.spawn(move || {
                    let res = probe_bridge_reachability(&b.address, Duration::from_millis(2500));
                    (b, res)
                })
            })
            .collect();

        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    for (b, res) in results {
        match res {
            Ok(ms) => println!(
                "  {} {:<24} [{}]  {}ms",
                "✓".green(),
                b.address,
                b.transport.magenta(),
                ms
            ),
            Err(e) => println!(
                "  {} {:<24} [{}]  connection failed ({e})",
                "✗".red(),
                b.address,
                b.transport.magenta(),
            ),
        }
    }
    Ok(())
}

pub fn ip_info() -> Result<()> {
    println!("{}", "Direct IP:".cyan());
    match ipcheck::lookup_direct() {
        Ok(info) => println!("  {} ({})", info.ip, info.label),
        Err(e) => println!("  {} {e}", "error:".red()),
    }
    println!("{}", "Via Tor (SOCKS, bypasses iptables):".cyan());
    match ipcheck::lookup_via_tor() {
        Ok(info) => println!("  {} ({})", info.ip, info.label),
        Err(e) => println!("  {} {e}", "error:".red()),
    }
    println!("{}", "Via transparent tunnel (plain curl as nobody, tests iptables):".cyan());
    match ipcheck::lookup_via_transparent_tunnel() {
        Ok(info) => println!("  {} ({})", info.ip, info.label),
        Err(e) => println!("  {} {e}", "error:".red()),
    }
    Ok(())
}

pub fn status() -> Result<()> {
    let s = network::current_status();
    let line = |label: &str, ok: bool| {
        let mark = if ok { "✓".green().to_string() } else { "✗".red().to_string() };
        println!("  {mark} {label}");
    };

    println!("{}", "torjet status (read from the kernel, not memory):".cyan());
    line("Transparent redirect chain (TORJET_TRANS) present", s.tunnel_chain_active);
    if s.tunnel_chain_active {
        println!("      packets redirected so far: {}", s.tunnel_packet_count);
        if s.tunnel_packet_count == 0 {
            println!("      {}", "0 packets — the chain exists but nothing has actually hit it yet".yellow());
        }
    }
    line("Protocol block (TORJET_PROTOBLOCK) present", s.protoblock_active);
    line("TCP/UDP egress guard (TORJET_EGRESS) present", s.egress_guard_active);
    line("IPv6 block (TORJET_IPV6BLOCK) present", s.ipv6_blocked);

    if s.snapshot_present {
        println!(
            "  {} a pre-torjet iptables snapshot exists. Run `sudo torjet recover` to restore it.",
            "!".yellow()
        );
    }

    let overall = if !s.tunnel_chain_active && !s.protoblock_active && !s.egress_guard_active && !s.ipv6_blocked {
        "NOT CONNECTED — networking is normal, nothing redirected".to_string()
    } else if s.tunnel_chain_active && s.protoblock_active && s.egress_guard_active {
        if s.ipv6_blocked {
            "CONNECTED".green().to_string()
        } else {
            format!("{} — IPv6 isn't blocked (install ip6tables for full protection)", "CONNECTED".green())
        }
    } else {
        "PARTIALLY CONNECTED — some rules are missing. Try `sudo torjet recover`.".yellow().to_string()
    };
    println!("\n{overall}");
    Ok(())
}

pub fn recover() -> Result<()> {
    println!("{}", "Force-restoring normal networking...".cyan());
    network::disconnect();
    dns::restore_resolv_conf();
    println!("{}", "✓ Done. Run `sudo torjet status` to confirm everything is clear.".green());
    Ok(())
}

pub fn health() -> Result<()> {
    println!("{}\n", "Torjet health (live kernel + leak state):".cyan());
    let checks = health::run(None);
    for c in &checks {
        let mark = if c.passed { "✓".green() } else { "✗".red() };
        println!("  {mark} {:<24} {}", c.name, c.detail);
    }
    println!();
    if health::all_passed(&checks) {
        println!("{}", "HEALTHY — runtime and leak checks passed.".green());
    } else {
        println!("{}", "DEGRADED — runtime or leak checks failed.".yellow());
    }
    Ok(())
}

pub fn security_scan(target: &str) -> Result<()> {
    println!("{}", format!("Torjet Security Lab — target {target}").cyan());
    println!("{}", "Scope: localhost / RFC1918 / link-local IPv4; TCP connect only".yellow());
    let findings = crate::security::scan(target, std::time::Duration::from_millis(350))?;
    if findings.is_empty() {
        println!("  {} No open ports found in the bounded common-service set.", "✓".green());
    } else {
        println!("\n  {:<7} {:<14} {:<8} LATENCY", "PORT", "SERVICE", "STATE");
        for f in findings {
            println!("  {:<7} {:<14} {:<8} {}ms", f.port, f.service, f.state.green(), f.latency_ms);
        }
    }
    Ok(())
}

pub fn lockdown() -> Result<()> {
    println!("{}", "Initiating strict network lockdown...".red().bold());
    network::teardown();
    crate::dns::restore_resolv_conf();
    
    network::enable_egress_guard()?;
    network::enable_ipv6_block()?;
    
    println!("{}", "✓ LOCKDOWN ACTIVE: All non-Tor egress traffic is dropped.".green());
    Ok(())
}

/// One-shot machine-readable bandwidth + circuit snapshot, meant for
/// external tooling (e.g. the Omarchy bar-widget plugin) rather than
/// human eyes. Prints a single line of JSON and exits. Doesn't require
/// root, same as `new_ip`/`ip`/`bridge_test` — it only needs to reach
/// Tor's ControlPort, which `new_ip` already proves works unprivileged.
pub fn speed() -> Result<()> {
    match control::ControlClient::connect() {
        Ok(mut client) => {
            let (read_bytes, written_bytes) = client.get_traffic().unwrap_or((0, 0));
            let route = client.get_circuit_route().unwrap_or(None);
            println!(
                "{{\"connected\":true,\"read_bytes\":{read_bytes},\"written_bytes\":{written_bytes},\"route\":{}}}",
                match &route {
                    Some(r) => format!("\"{}\"", r.replace('"', "'")),
                    None => "null".to_string(),
                }
            );
        }
        Err(e) => {
            println!(
                "{{\"connected\":false,\"read_bytes\":0,\"written_bytes\":0,\"route\":null,\"error\":\"{}\"}}",
                e.to_string().replace('"', "'").replace('\n', " ")
            );
        }
    }
    Ok(())
}

pub fn new_ip() -> Result<()> {
    println!("{}", "Requesting new Tor identity (NEWNYM)...".cyan());
    let mut client = control::ControlClient::connect()
        .context("Could not connect to Tor ControlPort. Is Tor running?")?;
    
    client.new_identity()?;
    println!("{}", "✓ Signal sent. Your next connections will use a new circuit and IP.".green());
    Ok(())
}
/// `torjet uninstall [--purge] [--yes]`.
///
/// Always: restore networking (rules, resolv.conf, IPv6 sysctl), stop tor,
/// remove the torjet binary and runtime state. With `--purge` also deletes
/// the config (/etc/torjet — your torrc and bridge lines), tor's data and
/// logs, and the `torjet-tor` user. The Tor binary in /opt/torjet is never
/// touched: the installer didn't put it there.
pub fn uninstall(purge: bool, yes: bool) -> Result<()> {
    use std::io::Write;
    println!("{}", "This will remove torjet:".yellow().bold());
    println!("  - restore normal networking and stop tor");
    println!("  - delete {}", paths::BIN_PATH);
    if purge {
        println!("  - delete {} (torrc + bridges), {}, {}", paths::CONFIG_DIR, paths::DATA_DIR, paths::LOG_DIR);
        println!("  - delete the `{}` user", paths::TOR_USER);
    } else {
        println!("  - KEEP {} (your torrc/bridges); add --purge to delete it", paths::CONFIG_DIR);
    }
    println!("  - leave {} alone (not installed by torjet)", paths::TOR_BIN);

    if !yes {
        print!("Continue? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(());
        }
    }

    // Network first: never leave the box in a fail-closed state.
    network::disconnect();
    dns::restore_resolv_conf();
    process::kill_torjet_tor_processes();
    println!("{}", "✓ networking restored, tor stopped".green());

    let mut failed = false;
    let mut remove_file = |p: &str| match std::fs::remove_file(p) {
        Ok(()) => println!("{} removed {p}", "✓".green()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => { failed = true; println!("{} {p}: {e}", "✗".red()); }
    };
    remove_file(paths::BIN_PATH);
    let mut dirs = vec![paths::RUN_DIR];
    if purge {
        dirs.extend([paths::CONFIG_DIR, paths::DATA_DIR, paths::LOG_DIR]);
    }
    for d in dirs {
        match std::fs::remove_dir_all(d) {
            Ok(()) => println!("{} removed {d}", "✓".green()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => { failed = true; println!("{} {d}: {e}", "✗".red()); }
        }
    }
    if purge {
        let out = std::process::Command::new("userdel").arg(paths::TOR_USER).output();
        match out {
            Ok(o) if o.status.success() => println!("{} removed user {}", "✓".green(), paths::TOR_USER),
            Ok(o) if o.status.code() == Some(6) => {} // no such user
            Ok(o) => { failed = true; println!("{} userdel: {}", "✗".red(), String::from_utf8_lossy(&o.stderr).trim()); }
            Err(e) => { failed = true; println!("{} userdel: {e}", "✗".red()); }
        }
    }

    if failed {
        println!("{}", "torjet uninstalled with some errors (see above).".yellow());
    } else {
        println!("{}", "✓ torjet uninstalled.".green());
    }
    Ok(())
}
