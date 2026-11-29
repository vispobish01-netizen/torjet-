use anyhow::{bail, Context, Result};
use colored::Colorize;
use std::fs;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::{normalize_bridge_raw, normalize_country_list, BridgeEntry, OnionForward, TorjetConfig};
use crate::ipc::{self, AppCgroupMode, IpcRequest, IpcResponse, TorState, TunnelState};
use crate::{control, dns, health, ipcheck, network, paths, process, torrc};

// -----------------------------------------------------------------------------
// FsuidGuard for bridge reachability probes without breaking active tunnel
// -----------------------------------------------------------------------------

#[derive(Debug)]
pub struct FsuidGuard {
    prev: u32,
    active: bool,
}

impl FsuidGuard {
    pub fn new() -> Self {
        if unsafe { libc::geteuid() } == 0 {
            if let Ok((uid, _)) = process::tor_user_ids() {
                let prev = unsafe { libc::setfsuid(uid as libc::uid_t) };
                let current = unsafe { libc::setfsuid(!0 as libc::uid_t) };
                if current as u32 == uid {
                    return Self {
                        prev: prev as u32,
                        active: true,
                    };
                }
            }
        }
        Self {
            prev: 0,
            active: false,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

impl Drop for FsuidGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                libc::setfsuid(self.prev as libc::uid_t);
                let _ = libc::setfsuid(!0 as libc::uid_t);
            }
        }
    }
}

pub fn probe_bridge_reachability(addr_str: &str, timeout: Duration) -> Result<u128, String> {
    // Adopt torjet-tor FSUID BEFORE resolving DNS so webtunnel/snowflake host lookups
    // work accurately even when transparent firewall rules are active.
    let fsuid = FsuidGuard::new();
    if unsafe { libc::geteuid() } == 0 && !fsuid.is_active() {
        return Err("setfsuid failed: thread could not adopt torjet-tor UID".into());
    }

    let mut addrs: Vec<SocketAddr> = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("resolve failed: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("no address resolved".to_string());
    }
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });

    let mut last_err = String::new();
    for addr in &addrs {
        let start = Instant::now();
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => {
                let elapsed = start.elapsed().as_millis();
                drop(stream);
                if elapsed == 0 && !addr.ip().is_loopback() {
                    return Err("intercepted locally by TransPort (0ms probe)".into());
                }
                return Ok(elapsed);
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    Err(last_err)
}

fn interpret_blackhole_probe(res: Result<u128, String>) -> Result<(), String> {
    match res {
        Ok(0) => Err("REGRESSION: blackhole connect reported 0ms (intercepted!)".into()),
        Ok(ms) => Err(format!("REGRESSION: blackhole connect succeeded ({ms}ms)")),
        Err(e) if e.contains("intercepted locally") => Err(format!("REGRESSION: {e}")),
        Err(_) => Ok(()),
    }
}

pub fn sanity_check_probe_blackhole() -> Result<(), String> {
    interpret_blackhole_probe(probe_bridge_reachability(
        "192.0.2.1:80",
        Duration::from_millis(150),
    ))
}

// -----------------------------------------------------------------------------
// Daemon lifecycle + up / down / lockdown / recover
// -----------------------------------------------------------------------------

fn ensure_daemon_running(auto_up: bool) -> Result<bool> {
    if ipc::daemon_alive() {
        return Ok(false);
    }
    crate::require_root_fn("up");

    fs::create_dir_all(paths::LOG_DIR).ok();
    let log_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(format!("{}/daemon.log", paths::LOG_DIR))
        .context("opening daemon log")?;
    let log_err = log_file.try_clone()?;

    let exe = std::env::current_exe().context("locating current executable")?;
    let mut cmd = Command::new(exe);
    cmd.arg("daemon");
    if auto_up {
        cmd.arg("--up");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd.spawn().context("spawning background torjet daemon")?;

    for _ in 0..40 {
        if ipc::daemon_alive() {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("timed out waiting for background torjet daemon to start")
}

pub fn up(profile: Option<String>, timeout_secs: u64) -> Result<()> {
    let spawned = ensure_daemon_running(false)?;
    if let Some(prof) = profile {
        match ipc::send_request(&IpcRequest::SetProfile { profile: prof.clone() })? {
            IpcResponse::Ok { .. } => println!("{} {}", "Profile:".cyan(), prof),
            IpcResponse::Error(e) => bail!("{e}"),
            _ => {}
        }
    }

    if !spawned {
        println!("{}", "Daemon already running — activating tunnel...".cyan());
    } else {
        println!("{}", "Started torjet background daemon — booting Tor & tunnel...".cyan());
    }

    ipc::send_request(&IpcRequest::TunnelUp)?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(30));
    let mut last_line = String::new();
    while Instant::now() < deadline {
        if let Ok(snap) = ipc::get_state() {
            let line = match &snap.tunnel_state {
                TunnelState::Inactive | TunnelState::Enabling => {
                    format!(
                        "Tor {:?} ({}%) — {}",
                        snap.tor_state, snap.bootstrap_pct, snap.bootstrap_msg
                    )
                }
                TunnelState::Verifying { attempt, max } => {
                    format!("Verifying transparent Tor exit ({attempt}/{max})...")
                }
                TunnelState::ActiveVerified => {
                    let ip = snap
                        .public_ip
                        .as_ref()
                        .map(|i| i.label.clone())
                        .unwrap_or_default();
                    let route = snap.circuit_route.unwrap_or_default();
                    println!("{}", format!("✓ Tunnel ACTIVE & VERIFIED — {ip}").green().bold());
                    if !route.is_empty() {
                        println!("  Circuit: {}", route.purple());
                    }
                    return Ok(());
                }
                TunnelState::Failed(reason) => {
                    bail!("tunnel activation failed: {reason}");
                }
                TunnelState::TorOffline => "Tor went offline while firewall active".into(),
                TunnelState::Lockdown => "Lockdown active".into(),
            };
            if line != last_line {
                println!("  {}", line.dimmed());
                last_line = line;
            }
        }
        std::thread::sleep(Duration::from_millis(400));
    }

    bail!("timed out waiting for tunnel verification (check `torjet status` / `torjet health`)")
}

pub fn down(stop_tor: bool, kill_daemon: bool) -> Result<()> {
    if ipc::daemon_alive() {
        println!("{}", "Disabling Torjet tunnel via daemon...".cyan());
        let _ = ipc::send_request(&IpcRequest::TunnelDown);
        for _ in 0..30 {
            if let Ok(snap) = ipc::get_state() {
                if !snap.tunnel_active && !matches!(snap.tunnel_state, TunnelState::Lockdown) {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if stop_tor {
            let _ = ipc::send_request(&IpcRequest::StopTor);
        }
        if kill_daemon {
            let _ = ipc::send_request(&IpcRequest::Shutdown);
        }
        println!("{}", "✓ Tunnel disabled — normal networking restored.".green());
        return Ok(());
    }

    crate::require_root_fn("down");
    println!("{}", "Restoring normal network routing...".cyan());
    network::disconnect();
    dns::restore_resolv_conf();
    if stop_tor {
        process::kill_torjet_tor_processes_graceful();
    }
    println!("{}", "✓ torjet rules removed — traffic is direct again.".green());
    Ok(())
}

pub fn recover() -> Result<()> {
    if ipc::daemon_alive() {
        let _ = ipc::send_request(&IpcRequest::TunnelDown);
        let _ = ipc::send_request(&IpcRequest::StopTor);
        let _ = ipc::send_request(&IpcRequest::Shutdown);
        std::thread::sleep(Duration::from_millis(300));
    }
    println!("{}", "Force-restoring normal networking & clearing all torjet state...".cyan());
    network::disconnect();
    dns::restore_resolv_conf();
    process::kill_torjet_tor_processes_graceful();
    let _ = fs::remove_file(paths::IPC_SOCKET_PATH);
    let _ = fs::remove_file(paths::DAEMON_PID_PATH);
    println!("{}", "✓ Done. Run `torjet status` to confirm everything is clear.".green());
    Ok(())
}

pub fn lockdown() -> Result<()> {
    if ipc::daemon_alive() {
        match ipc::send_request(&IpcRequest::Lockdown)? {
            IpcResponse::Ok { .. } => {
                println!(
                    "{}",
                    "✓ LOCKDOWN ACTIVE: All non-Tor egress, LAN DNS, IPv6 & FORWARD dropped.".red().bold()
                );
                return Ok(());
            }
            IpcResponse::Error(e) => bail!("{e}"),
            _ => {}
        }
    }

    crate::require_root_fn("lockdown");
    let cfg = TorjetConfig::load_or_init()?;
    println!("{}", "Initiating strict network lockdown...".red().bold());
    dns::restore_resolv_conf();
    network::enable_lockdown(&cfg)?;
    println!(
        "{}",
        "✓ LOCKDOWN ACTIVE: All non-Tor egress, LAN DNS, IPv6 & FORWARD dropped.".green()
    );
    Ok(())
}

// -----------------------------------------------------------------------------
// Per-app kernel cgroup v2 split tunneling (`torjet run` & `torjet bypass`)
// -----------------------------------------------------------------------------

pub fn run_in_tunnel(command: Vec<String>, socks_env: bool) -> Result<()> {
    if command.is_empty() {
        bail!("usage: torjet run <COMMAND> [ARGS...]");
    }
    if !ipc::daemon_alive() {
        bail!(
            "torjet daemon is not running — start it first (`sudo systemctl start torjet` or `sudo torjet daemon &`)"
        );
    }

    let pid = std::process::id();
    match ipc::send_request(&IpcRequest::RegisterAppCgroup {
        pid,
        mode: AppCgroupMode::Tunnel,
    })? {
        IpcResponse::Ok { .. } => {}
        IpcResponse::Error(e) => bail!("failed to attach app cgroup: {e}"),
        _ => bail!("unexpected IPC response"),
    }

    // Wait briefly if Tor just started so the app's very first TCP packet succeeds.
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        if let Ok(snap) = ipc::get_state() {
            if snap.tor_state == TorState::Running {
                break;
            }
        }
        if Instant::now() >= deadline {
            eprintln!(
                "{}",
                "torjet: warning — Tor is still bootstrapping; launching app inside cgroup guard anyway".yellow()
            );
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    cmd.env("TORJET_APP_TUNNEL", "1");
    if socks_env {
        let proxy = format!("socks5h://127.0.0.1:{}", paths::SOCKS_PORT);
        cmd.env("ALL_PROXY", &proxy);
        cmd.env("all_proxy", &proxy);
        cmd.env("HTTP_PROXY", &proxy);
        cmd.env("HTTPS_PROXY", &proxy);
    }
    let err = cmd.exec();
    bail!("exec `{}` failed: {err}", command[0])
}

pub fn run_bypass(command: Vec<String>) -> Result<()> {
    if command.is_empty() {
        bail!("usage: torjet bypass <COMMAND> [ARGS...]");
    }
    if ipc::daemon_alive() {
        let pid = std::process::id();
        match ipc::send_request(&IpcRequest::RegisterAppCgroup {
            pid,
            mode: AppCgroupMode::Bypass,
        })? {
            IpcResponse::Ok { .. } => {}
            IpcResponse::Error(e) => bail!("failed to attach bypass cgroup: {e}"),
            _ => bail!("unexpected IPC response"),
        }
    }
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    cmd.env("TORJET_BYPASS", "1");
    let err = cmd.exec();
    bail!("exec `{}` failed: {err}", command[0])
}

// -----------------------------------------------------------------------------
// Status, Speed, Health / Leak Audit, IP, New IP, DNS Log
// -----------------------------------------------------------------------------

pub fn status(json_out: bool) -> Result<()> {
    let kernel = network::current_status();
    let daemon_snap = ipc::get_state().ok();

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "kernel": kernel,
                "daemon": daemon_snap,
            }))?
        );
        return Ok(());
    }

    let line = |label: &str, ok: bool| {
        let mark = if ok { "✓".green().to_string() } else { "✗".red().to_string() };
        println!("  {mark} {label}");
    };

    println!(
        "{}",
        format!("torjet status (kernel backend: {}):", kernel.backend).cyan()
    );
    line("Transparent redirect active", kernel.tunnel_chain_active);
    if kernel.tunnel_chain_active {
        println!("      packets redirected: {}", kernel.tunnel_packet_count);
    }
    line("Egress & protocol guard active", kernel.egress_guard_active);
    line("FORWARD leak guard active", kernel.forward_blocked);
    line("IPv6 egress block active", kernel.ipv6_blocked);
    line("Per-app cgroup split tunnel active", kernel.app_tunnel_active);

    if let Some(snap) = daemon_snap {
        println!(
            "  {} Daemon: running (Tor: {:?} {}%, State: {:?}, Profile: {})",
            "●".green(),
            snap.tor_state,
            snap.bootstrap_pct,
            snap.tunnel_state,
            snap.active_profile
        );
        if let Some(ref ip) = snap.public_ip {
            println!("  Public IP: {}", ip.label.green());
        }
        if let Some(ref route) = snap.circuit_route {
            println!("  Circuit:   {}", route.purple());
        }
    } else {
        println!("  {} Daemon: not running", "○".dimmed());
    }

    println!("\nMode: {}", kernel.mode.to_uppercase().bold());
    Ok(())
}

pub fn speed() -> Result<()> {
    if let Ok(snap) = ipc::get_state() {
        let connected = snap.tunnel_active && snap.tunnel_verified;
        println!(
            "{}",
            serde_json::json!({
                "connected": connected,
                "tunnel_active": snap.tunnel_active,
                "tunnel_verified": snap.tunnel_verified,
                "tor_running": snap.tor_state == TorState::Running,
                "mode": format!("{:?}", snap.tunnel_state),
                "rx_bps": snap.rx_bps,
                "tx_bps": snap.tx_bps,
                "read_bytes": snap.total_down_bytes,
                "written_bytes": snap.total_up_bytes,
                "route": snap.circuit_route,
                "exit_ip": snap.public_ip.map(|i| i.ip),
                "bootstrap_pct": snap.bootstrap_pct,
            })
        );
        return Ok(());
    }

    let kernel = network::current_status();
    match control::ControlClient::connect() {
        Ok(mut client) => {
            let (read_bytes, written_bytes) = client.get_traffic().unwrap_or((0, 0));
            let route = client.get_circuit_route().unwrap_or(None);
            println!(
                "{}",
                serde_json::json!({
                    "connected": kernel.tunnel_chain_active,
                    "tunnel_active": kernel.tunnel_chain_active,
                    "tunnel_verified": false,
                    "tor_running": true,
                    "mode": kernel.mode,
                    "rx_bps": 0.0,
                    "tx_bps": 0.0,
                    "read_bytes": read_bytes,
                    "written_bytes": written_bytes,
                    "route": route,
                })
            );
        }
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({
                    "connected": false,
                    "tunnel_active": kernel.tunnel_chain_active,
                    "tunnel_verified": false,
                    "tor_running": false,
                    "mode": kernel.mode,
                    "rx_bps": 0.0,
                    "tx_bps": 0.0,
                    "read_bytes": 0,
                    "written_bytes": 0,
                    "route": null,
                    "error": format!("{e:#}"),
                })
            );
        }
    }
    Ok(())
}

pub fn health() -> Result<()> {
    println!("{}\n", "Torjet Health + Leak Auditor (kernel + /proc/net + live path):".cyan());
    let before = ipc::get_state()
        .ok()
        .and_then(|s| s.before_ip)
        .map(|b| b.ip);
    let checks = health::run(before.as_deref());
    for c in &checks {
        let mark = if c.passed {
            "✓".green()
        } else if !c.blocking {
            "!".yellow()
        } else {
            "✗".red()
        };
        println!("  {mark} {:<28} {}", c.name, c.detail);
    }
    println!();
    if health::all_passed(&checks) {
        println!("{}", "HEALTHY — runtime and leak checks passed.".green().bold());
    } else {
        println!("{}", "DEGRADED — runtime or leak checks failed.".yellow().bold());
    }
    Ok(())
}

pub fn ip_info() -> Result<()> {
    let active = network::current_status().tunnel_chain_active;
    if active {
        println!(
            "{}",
            "Note: transparent tunnel is ACTIVE — non-Tor requests are redirected through Tor.\n"
                .yellow()
        );
    } else {
        println!("{}", "Direct IP:".cyan());
        match ipcheck::lookup_direct() {
            Ok(info) => println!("  {} ({})", info.ip, info.label),
            Err(e) => println!("  {} {e}", "error:".red()),
        }
    }

    println!("{}", "Via Tor (SOCKS5 :9050):".cyan());
    match ipcheck::lookup_via_tor() {
        Ok(info) => println!("  {} ({})", info.ip, info.label),
        Err(e) => println!("  {} {e}", "error:".red()),
    }

    println!("{}", "Via transparent tunnel (plain curl):".cyan());
    match ipcheck::lookup_via_transparent_tunnel() {
        Ok(info) => println!("  {} ({})", info.ip, info.label),
        Err(e) => println!("  {} {e}", "error:".red()),
    }

    let exits = control::get_built_exit_ips();
    if !exits.is_empty() {
        println!("{} {}", "Built Tor circuit exit IPs:".cyan(), exits.join(", "));
    }
    Ok(())
}

pub fn new_ip() -> Result<()> {
    if ipc::daemon_alive() {
        match ipc::send_request(&IpcRequest::NewIdentity)? {
            IpcResponse::Ok { message } => {
                println!("{}", format!("✓ {message}").green());
                return Ok(());
            }
            IpcResponse::Error(e) => bail!("{e}"),
            _ => {}
        }
    }
    println!("{}", "Requesting new Tor identity (NEWNYM)...".cyan());
    let mut client = control::ControlClient::connect()
        .context("Could not connect to Tor ControlPort. Is Tor running?")?;
    client.new_identity()?;
    println!("{}", "✓ Signal sent. New connections will use a fresh circuit.".green());
    Ok(())
}

pub fn dns_log() -> Result<()> {
    let snap = ipc::get_state().context("DNS monitor requires running torjet daemon")?;
    if snap.dns_queries.is_empty() {
        println!("{}", "No DNS queries recorded yet.".dimmed());
        return Ok(());
    }
    println!("{:<6} {:<7} {:<10} {:<10} DOMAIN", "AGE", "TYPE", "RCODE", "LATENCY");
    for q in snap.dns_queries {
        let lat = if q.cached {
            format!("{}ms*", q.latency_ms)
        } else {
            format!("{}ms", q.latency_ms)
        };
        println!("{:<6} {:<7} {:<10} {:<10} {}", format!("{}s", q.age_secs), q.qtype, q.rcode, lat, q.qname);
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Bridges, Exit Countries, Onion Services, Config
// -----------------------------------------------------------------------------

pub fn bridge_test() -> Result<()> {
    let cfg = TorjetConfig::load_or_init()?;
    let bridges: Vec<_> = cfg
        .tor
        .bridges
        .iter()
        .filter_map(|e| torrc::parse_bridge_line(&e.raw).map(|b| (e.enabled, b)))
        .collect();

    if bridges.is_empty() {
        println!("{}", "No bridges configured in /etc/torjet/config.toml.".yellow());
        return Ok(());
    }

    if let Err(e) = sanity_check_probe_blackhole() {
        println!("{}", format!("  ⚠ WARNING: {e}\n").yellow());
    }

    println!("{}", format!("Testing {} bridge(s) concurrently...\n", bridges.len()).cyan());

    let results: Vec<(bool, torrc::BridgeLine, Result<u128, String>)> = std::thread::scope(|s| {
        let handles: Vec<_> = bridges
            .into_iter()
            .map(|(en, b)| {
                s.spawn(move || {
                    let target = b.probe_target();
                    let res = probe_bridge_reachability(&target, Duration::from_millis(2500));
                    (en, b, res)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    for (en, b, res) in results {
        let tag = if en { "on " } else { "off" };
        match res {
            Ok(ms) => println!(
                "  {} [{}] {:<24} [{}]  {}ms",
                "✓".green(),
                tag,
                b.address,
                b.transport.magenta(),
                ms
            ),
            Err(e) => println!(
                "  {} [{}] {:<24} [{}]  failed ({e})",
                "✗".red(),
                tag,
                b.address,
                b.transport.magenta()
            ),
        }
    }
    Ok(())
}

pub fn bridges_list() -> Result<()> {
    let cfg = TorjetConfig::load_or_init()?;
    println!(
        "UseBridges: {}  ({} configured)\n",
        if cfg.tor.use_bridges { "ON".green() } else { "OFF".yellow() },
        cfg.tor.bridges.len()
    );
    for (i, b) in cfg.tor.bridges.iter().enumerate() {
        let mark = if b.enabled { "●".green() } else { "○".dimmed() };
        println!("  [{:>2}] {mark} {}", i + 1, b.raw);
    }
    Ok(())
}

fn save_and_sync_config(cfg: TorjetConfig, restart_tor: bool) -> Result<()> {
    cfg.save()?;
    if ipc::daemon_alive() {
        let _ = ipc::send_request(&IpcRequest::UpdateConfig {
            config: Box::new(cfg),
            restart_tor,
        });
    }
    Ok(())
}

pub fn bridges_add(raw: String) -> Result<()> {
    let norm = normalize_bridge_raw(&raw);
    if torrc::parse_bridge_line(&norm).is_none() {
        bail!("invalid bridge line: `{raw}`");
    }
    let mut cfg = TorjetConfig::load_or_init()?;
    cfg.tor.bridges.push(BridgeEntry {
        raw: norm.clone(),
        enabled: true,
        label: "cli".into(),
    });
    cfg.tor.use_bridges = true;
    save_and_sync_config(cfg, true)?;
    println!("{}", format!("✓ Added bridge: {norm}").green());
    Ok(())
}

pub fn bridges_remove(index: usize) -> Result<()> {
    let mut cfg = TorjetConfig::load_or_init()?;
    if index == 0 || index > cfg.tor.bridges.len() {
        bail!("invalid bridge index {index} (valid: 1..={})", cfg.tor.bridges.len());
    }
    let removed = cfg.tor.bridges.remove(index - 1);
    save_and_sync_config(cfg, true)?;
    println!("{}", format!("✓ Removed bridge: {}", removed.raw).green());
    Ok(())
}

pub fn bridges_rotate() -> Result<()> {
    if ipc::daemon_alive() {
        let _ = ipc::send_request(&IpcRequest::RotateBridge)?;
        println!("{}", "✓ Requested bridge rotation via daemon.".green());
        return Ok(());
    }
    let mut cfg = TorjetConfig::load_or_init()?;
    match torrc::rotate_bridges_in_config(&mut cfg) {
        Some(b) => {
            cfg.save()?;
            println!("{} {} ({})", "✓ Rotated primary bridge ->".green(), b.address, b.transport);
        }
        None => println!("{}", "No alternative bridges available to rotate.".yellow()),
    }
    Ok(())
}

pub fn fetch_bridges(
    transport_filter: Option<String>,
    auto_all: bool,
    replace_opt: Option<bool>,
    test_reachability: bool,
) -> Result<()> {
    let mut cfg = TorjetConfig::load_or_init()?;
    println!(
        "{}",
        format!(
            "Fetching dynamic & builtin bridges from bridges.torproject.org...\n  {} (+ defaults/builtin)",
            torrc::SETTINGS_URL
        )
        .cyan()
    );
    let mut fetched = torrc::fetch_moat_defaults_with_proxy(if cfg.tor.upstream_proxy.trim().is_empty() {
        None
    } else {
        Some(cfg.tor.upstream_proxy.as_str())
    })?;

    if let Some(ref t) = transport_filter {
        let t_low = t.to_ascii_lowercase();
        fetched.retain(|b| b.transport.to_ascii_lowercase() == t_low);
    }
    if fetched.is_empty() {
        println!("{}", "No matching bridges returned.".yellow());
        return Ok(());
    }
    fetched.sort_by_key(|b| torrc::is_bridge_in_config(&cfg, &b.raw));
    let new_count = fetched
        .iter()
        .filter(|b| !torrc::is_bridge_in_config(&cfg, &b.raw))
        .count();
    println!(
        "{}",
        format!(
            "✓ Received {} bridge(s) ({new_count} new vs already configured).\n",
            fetched.len()
        )
        .green()
    );

    let pretested = if test_reachability {
        println!("{}", "Testing reachability...".cyan());
        let tested: Vec<(usize, Result<u128, String>)> = std::thread::scope(|s| {
            let handles: Vec<_> = fetched
                .iter()
                .enumerate()
                .map(|(idx, b)| {
                    s.spawn(move || {
                        (
                            idx,
                            probe_bridge_reachability(&b.probe_target(), Duration::from_millis(2500)),
                        )
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (idx, res) in &tested {
            let b = &fetched[*idx];
            let tag = if torrc::is_bridge_in_config(&cfg, &b.raw) {
                "saved".dimmed()
            } else {
                "NEW".green().bold()
            };
            match res {
                Ok(ms) => println!(
                    "  {} [{}] {:<28} {} {}ms",
                    "✓".green(),
                    b.transport,
                    b.probe_target(),
                    tag,
                    ms
                ),
                Err(e) => println!(
                    "  {} [{}] {:<28} {} unreachable ({e})",
                    "✗".red(),
                    b.transport,
                    b.probe_target(),
                    tag
                ),
            }
        }
        Some(tested)
    } else {
        None
    };

    let selected_indices: Vec<usize> = if auto_all {
        if let Some(ref tested) = pretested {
            let new_ok: Vec<usize> = tested
                .iter()
                .filter(|(i, r)| r.is_ok() && !torrc::is_bridge_in_config(&cfg, &fetched[*i].raw))
                .map(|(i, _)| *i)
                .collect();
            let ok: Vec<usize> = tested.iter().filter(|(_, r)| r.is_ok()).map(|(i, _)| *i).collect();
            if !new_ok.is_empty() {
                new_ok
            } else if !ok.is_empty() {
                ok
            } else {
                (0..fetched.len()).collect()
            }
        } else {
            let new_indices: Vec<usize> = fetched
                .iter()
                .enumerate()
                .filter(|(_, b)| !torrc::is_bridge_in_config(&cfg, &b.raw))
                .map(|(i, _)| i)
                .collect();
            if new_indices.is_empty() {
                (0..fetched.len()).collect()
            } else {
                new_indices
            }
        }
    } else {
        use std::io::{stdin, stdout, Write};
        for (i, b) in fetched.iter().enumerate() {
            let status_tag = if torrc::is_bridge_in_config(&cfg, &b.raw) {
                "[saved]".dimmed()
            } else {
                "[NEW]  ".green().bold()
            };
            println!(
                "  [{:>2}] {} {:<10} {:<28} ({})",
                i + 1,
                status_tag,
                b.transport.magenta(),
                b.probe_target(),
                b.source
            );
        }
        print!("\nSelect indices (e.g. 1,2,3 or 1-4 or 'all', 'q' cancel): ");
        stdout().flush()?;
        let mut inp = String::new();
        stdin().read_line(&mut inp)?;
        let s = inp.trim().to_ascii_lowercase();
        if s == "q" || s.is_empty() {
            println!("Aborted.");
            return Ok(());
        } else if s == "all" || s == "a" {
            (0..fetched.len()).collect()
        } else {
            let mut picks = Vec::new();
            for part in s.split([',', ' ']) {
                let p = part.trim();
                if let Some((a, b)) = p.split_once('-') {
                    if let (Ok(sa), Ok(sb)) = (a.parse::<usize>(), b.parse::<usize>()) {
                        for n in sa..=sb {
                            if n >= 1 && n <= fetched.len() {
                                picks.push(n - 1);
                            }
                        }
                    }
                } else if let Ok(n) = p.parse::<usize>() {
                    if n >= 1 && n <= fetched.len() {
                        picks.push(n - 1);
                    }
                }
            }
            picks.sort_unstable();
            picks.dedup();
            picks
        }
    };

    if selected_indices.is_empty() {
        println!("{}", "No valid bridges selected.".yellow());
        return Ok(());
    }

    let selected_lines: Vec<String> = selected_indices
        .iter()
        .map(|&i| fetched[i].raw.clone())
        .collect();
    for w in torrc::check_bridge_warnings(&selected_lines) {
        println!("{}", format!("  ⚠ WARNING: {w}").yellow().bold());
    }

    let replace = replace_opt.unwrap_or(false);
    let count = torrc::apply_selected_bridges_to_config(&mut cfg, &selected_lines, replace);
    save_and_sync_config(cfg, true)?;
    println!(
        "{}",
        format!("✓ Saved {count} bridge(s) to {}.", paths::CONFIG_TOML_PATH).green().bold()
    );
    Ok(())
}

pub fn set_exit(countries_arg: String, strict: bool) -> Result<()> {
    let mut cfg = TorjetConfig::load_or_init()?;
    let list = if countries_arg.eq_ignore_ascii_case("auto") || countries_arg.trim().is_empty() {
        Vec::new()
    } else {
        let raw: Vec<String> = countries_arg
            .split([',', ' '])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        normalize_country_list(&raw)
    };
    cfg.tor.exit_nodes = list.clone();
    cfg.tor.strict_nodes = strict;
    cfg.save()?;

    if ipc::daemon_alive() {
        let _ = ipc::send_request(&IpcRequest::SetExitNodes {
            countries: list.clone(),
            strict,
        });
    }
    let label = if list.is_empty() {
        "Auto".to_string()
    } else {
        list.join(",")
    };
    println!("{}", format!("✓ Exit nodes set to: {label} (strict={strict})").green());
    Ok(())
}

pub fn onion_list() -> Result<()> {
    let cfg = TorjetConfig::load_or_init()?;
    if cfg.onion_services.forwards.is_empty() {
        println!("{}", "No .onion hidden service forwards configured.".dimmed());
        return Ok(());
    }
    for f in &cfg.onion_services.forwards {
        let host_path = Path::new(paths::ONION_DIR).join(&f.name).join("hostname");
        let host = fs::read_to_string(host_path)
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "(generated once Tor starts)".into());
        println!("  {}  port {} -> {}  [{}]", f.name.cyan(), f.virtual_port, f.target, host.green());
    }
    Ok(())
}

pub fn onion_add(name: String, virtual_port: u16, target: String) -> Result<()> {
    let mut cfg = TorjetConfig::load_or_init()?;
    cfg.onion_services.forwards.push(OnionForward {
        name: name.clone(),
        virtual_port,
        target: target.clone(),
    });
    save_and_sync_config(cfg, true)?;
    println!("{}", format!("✓ Added onion service `{name}` ({virtual_port} -> {target})").green());
    Ok(())
}

pub fn onion_remove(name: String) -> Result<()> {
    let mut cfg = TorjetConfig::load_or_init()?;
    let before = cfg.onion_services.forwards.len();
    cfg.onion_services.forwards.retain(|f| f.name != name);
    if cfg.onion_services.forwards.len() == before {
        bail!("onion service `{name}` not found");
    }
    save_and_sync_config(cfg, true)?;
    println!("{}", format!("✓ Removed onion service `{name}`").green());
    Ok(())
}

pub fn config_show() -> Result<()> {
    let cfg = TorjetConfig::load_or_init()?;
    println!("{}", toml::to_string_pretty(&cfg)?);
    Ok(())
}

pub fn config_verify() -> Result<()> {
    let cfg = TorjetConfig::load_or_init()?;
    let custom = fs::read_to_string(paths::TORRC_CUSTOM_PATH).ok();
    if let Some(ref raw) = custom {
        for w in torrc::check_custom_torrc_conflicts(raw) {
            println!("{}", format!("⚠ {w}").yellow());
        }
    }
    torrc::verify_rendered_torrc(&cfg, custom.as_deref())?;
    println!("{}", "✓ config.toml and generated torrc verified cleanly by Tor.".green());
    Ok(())
}

pub fn spawn_editor(path: &str) -> Result<(String, std::process::ExitStatus)> {
    let raw = std::env::var("VISUAL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("EDITOR").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "nano".to_string());
    let mut parts = raw.split_whitespace();
    let bin = parts.next().unwrap_or("nano");
    let mut cmd = Command::new(bin);
    cmd.args(parts);
    cmd.arg(path);
    let status = cmd.status().with_context(|| format!("launching editor `{raw}`"))?;
    Ok((raw, status))
}

pub fn edit_config() -> Result<()> {
    let cfg = TorjetConfig::load_or_init()?;
    if !Path::new(paths::CONFIG_TOML_PATH).exists() {
        cfg.save()?;
    }
    let (editor, status) = spawn_editor(paths::CONFIG_TOML_PATH)?;
    if !status.success() {
        println!("{}", format!("{editor} exited with {status}").yellow());
    }
    if let Err(e) = config_verify() {
        println!("{}", format!("⚠ Warning: config verification failed: {e:#}").red());
    } else if ipc::daemon_alive() {
        let updated = TorjetConfig::load_or_init()?;
        let _ = save_and_sync_config(updated, true);
    }
    Ok(())
}

fn prompt_line(prompt: &str) -> Result<String> {
    use std::io::Write;
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut ans = String::new();
    std::io::stdin().read_line(&mut ans)?;
    Ok(ans.trim().to_string())
}

fn print_torrc_advanced_warning() {
    println!(
        "{}",
        "⚠  ADVANCED USERS ONLY — RAW TORRC OVERRIDES (/etc/torjet/torrc.custom)".yellow().bold()
    );
    println!(
        "{}",
        "   Directives added here bypass Torjet profiles and are appended to Tor's config."
            .yellow()
    );
    println!(
        "{}",
        "   NEVER override TransPort, DNSPort, ControlPort, SocksPort, DataDirectory, User,"
            .red()
    );
    println!(
        "{}",
        "   CookieAuthFile, RunAsDaemon, or set DisableNetwork 1 — leaks or outages will occur."
            .red()
    );
}

pub fn torrc_show(rendered: bool) -> Result<()> {
    let cfg = TorjetConfig::load_or_init()?;
    if rendered {
        let custom = torrc::read_custom_torrc();
        let text = torrc::render_torrc(
            &cfg,
            if custom.trim().is_empty() {
                None
            } else {
                Some(custom.as_str())
            },
        );
        println!("{text}");
    } else {
        print_torrc_advanced_warning();
        println!();
        let custom = torrc::read_custom_torrc();
        if custom.trim().is_empty() {
            println!("{}", "(no custom directives set in /etc/torjet/torrc.custom)".dimmed());
        } else {
            for w in torrc::check_custom_torrc_conflicts(&custom) {
                println!("{}", format!("⚠ {w}").yellow());
            }
            println!("{custom}");
        }
    }
    Ok(())
}

pub fn torrc_verify() -> Result<()> {
    config_verify()
}

pub fn torrc_edit(skip_initial_confirm: bool, force_conflicts: bool) -> Result<()> {
    let cfg = TorjetConfig::load_or_init()?;
    let cfg_clone = cfg.clone();
    torrc_edit_with(
        &cfg,
        skip_initial_confirm,
        force_conflicts,
        |candidate, force| {
            if ipc::daemon_alive() {
                match ipc::send_request(&IpcRequest::SaveCustomTorrc {
                    content: candidate,
                    force,
                    restart_tor: true,
                })? {
                    IpcResponse::Ok { message } => Ok(format!("{message} & reloading running daemon Tor.")),
                    IpcResponse::Error(e) => bail!("{e}"),
                    _ => Ok("updated custom torrc.".into()),
                }
            } else {
                torrc::validate_and_save_custom_torrc(&cfg_clone, &candidate, force)?;
                let _ = torrc::write_runtime_torrc(&cfg_clone);
                Ok("Verified and saved /etc/torjet/torrc.custom.".into())
            }
        },
    )
}

/// Interactive `$EDITOR` flow for `/etc/torjet/torrc.custom` with advanced-user
/// warnings, `tor --verify-config` validation, conflict prompt, and re-edit recovery.
pub fn torrc_edit_with<F>(
    cfg: &TorjetConfig,
    skip_initial_confirm: bool,
    force_conflicts: bool,
    mut on_commit: F,
) -> Result<()>
where
    F: FnMut(String, bool) -> Result<String>,
{
    print_torrc_advanced_warning();
    if !skip_initial_confirm {
        let ans = prompt_line("Proceed with editing raw /etc/torjet/torrc.custom? [y/N]: ")?;
        if !ans.eq_ignore_ascii_case("y") && !ans.eq_ignore_ascii_case("yes") {
            println!("Aborted without modifying torrc.custom.");
            return Ok(());
        }
    }

    fs::create_dir_all(paths::RUN_DIR).ok();
    let staging = format!("{}/.torrc.custom.edit.{}", paths::RUN_DIR, std::process::id());
    fs::write(&staging, torrc::read_custom_torrc_or_template())
        .with_context(|| format!("creating staging file {staging}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staging, fs::Permissions::from_mode(0o600));
    }

    let result = (|| -> Result<()> {
        loop {
            let (editor, status) = spawn_editor(&staging)?;
            if !status.success() {
                println!("{}", format!("{editor} exited with {status}").yellow());
            }
            let candidate = fs::read_to_string(&staging)
                .with_context(|| format!("reading edited {staging}"))?;

            if let Err(e) = torrc::verify_rendered_torrc(cfg, Some(&candidate)) {
                println!("{}", format!("✗ Tor rejected this torrc:\n{e:#}").red());
                let next = prompt_line("[e] Re-edit in editor or [q] Discard changes? [e/q]: ")?;
                if next.eq_ignore_ascii_case("e") {
                    continue;
                }
                println!("Discarded changes; live torrc.custom untouched.");
                return Ok(());
            }

            let conflicts = torrc::check_custom_torrc_conflicts(&candidate);
            let mut force = force_conflicts;
            if !conflicts.is_empty() {
                println!("{}", "⚠ Protected core directive conflict detected:".yellow().bold());
                for c in &conflicts {
                    println!("{}", format!("  - {c}").yellow());
                }
                if !force {
                    let ans = prompt_line("Apply anyway despite conflict risk? [y/N/e(dit)]: ")?;
                    if ans.eq_ignore_ascii_case("e") {
                        continue;
                    }
                    if ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") {
                        force = true;
                    } else {
                        println!("Discarded changes; live torrc.custom untouched.");
                        return Ok(());
                    }
                }
            }

            let msg = on_commit(candidate, force)?;
            println!("{}", format!("✓ {msg}").green());
            return Ok(());
        }
    })();

    let _ = fs::remove_file(&staging);
    result
}

pub fn torrc_reset(skip_confirm: bool) -> Result<()> {
    if !skip_confirm {
        let ans = prompt_line("Clear all custom directives in /etc/torjet/torrc.custom? [y/N]: ")?;
        if !ans.eq_ignore_ascii_case("y") && !ans.eq_ignore_ascii_case("yes") {
            println!("Aborted.");
            return Ok(());
        }
    }
    if ipc::daemon_alive() {
        match ipc::send_request(&IpcRequest::SaveCustomTorrc {
            content: String::new(),
            force: true,
            restart_tor: true,
        })? {
            IpcResponse::Ok { message } => println!("{}", format!("✓ {message}").green()),
            IpcResponse::Error(e) => bail!("{e}"),
            _ => {}
        }
    } else {
        let cfg = TorjetConfig::load_or_init()?;
        torrc::validate_and_save_custom_torrc(&cfg, "", true)?;
        let _ = torrc::write_runtime_torrc(&cfg);
        println!("{}", "✓ Reset /etc/torjet/torrc.custom to empty.".green());
    }
    Ok(())
}

pub fn uninstall(purge: bool, yes: bool) -> Result<()> {
    use std::io::Write;
    println!("{}", "This will remove torjet:".yellow().bold());
    println!("  - stop daemon, restore normal networking and stop tor");
    println!("  - delete {}, {}, {}", paths::BIN_PATH, paths::OPT_DIR, paths::SYSTEMD_UNIT_PATH);
    if purge {
        println!(
            "  - delete {} (config.toml + torrc), {}, {}",
            paths::CONFIG_DIR, paths::DATA_DIR, paths::LOG_DIR
        );
        println!("  - delete the `{}` user and `{}` group", paths::TOR_USER, paths::IPC_GROUP);
    } else {
        println!("  - KEEP {} (your config); add --purge to delete it", paths::CONFIG_DIR);
    }

    if !yes {
        print!("Continue? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(());
        }
    }

    let _ = Command::new("systemctl")
        .args(["disable", "--now", "torjet.service"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let _ = recover();

    let mut failed = false;
    for f in [paths::BIN_PATH, paths::SYSTEMD_UNIT_PATH] {
        match fs::remove_file(f) {
            Ok(()) => println!("{} removed {f}", "✓".green()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                failed = true;
                println!("{} {f}: {e}", "✗".red());
            }
        }
    }

    let mut dirs = vec![paths::RUN_DIR, paths::OPT_DIR, paths::CGROUP_TUNNEL_DIR, paths::CGROUP_BYPASS_DIR];
    if purge {
        dirs.extend([paths::CONFIG_DIR, paths::DATA_DIR, paths::LOG_DIR]);
    }
    for d in dirs {
        match fs::remove_dir_all(d) {
            Ok(()) => println!("{} removed {d}", "✓".green()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                failed = true;
                println!("{} {d}: {e}", "✗".red());
            }
        }
    }
    if purge {
        for cmd in [
            ("userdel", paths::TOR_USER),
            ("groupdel", paths::IPC_GROUP),
        ] {
            let _ = Command::new(cmd.0).arg(cmd.1).output();
        }
    }

    if failed {
        println!("{}", "torjet uninstalled with some errors.".yellow());
    } else {
        println!("{}", "✓ torjet uninstalled.".green());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanity_check_probe_blackhole() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let closed_probe = probe_bridge_reachability(&closed_addr.to_string(), Duration::from_millis(150));
        assert!(interpret_blackhole_probe(closed_probe).is_ok());

        let open = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open_addr = open.local_addr().unwrap();
        let open_probe = probe_bridge_reachability(&open_addr.to_string(), Duration::from_millis(150));
        assert!(interpret_blackhole_probe(open_probe).is_err());
    }
}
