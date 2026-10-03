use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io::stdout;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::app::{App, TorState};
use crate::{control, dns, health, ipcheck, network, process, torrc};

const PROFILES: &[&str] = &["default", "fast", "bridges-only"];

/// Set by the signal handler; polled by the main loop.
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

/// BUG FIX: this handler used to run the whole teardown itself
/// (`Command::output()`, allocation, file I/O) from inside the signal
/// handler. None of that is async-signal-safe: if SIGTERM/SIGHUP landed
/// while the main thread was inside malloc, the handler deadlocked on the
/// allocator lock and the process hung with the egress guard still up
/// (network dead). It also `exit()`ed without restoring the terminal or
/// stopping tor.
///
/// Now the FIRST signal only sets a flag (async-signal-safe); the main
/// loop notices within ~150ms and runs the normal, complete cleanup path
/// (stop tor, drop rules, restore resolv.conf and the terminal). A SECOND
/// signal means the loop is stuck (e.g. blocked in $EDITOR), so it falls
/// back to the old best-effort forced teardown.
extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    if !SHUTDOWN_REQUESTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = disable_raw_mode();
    let _ = execute!(stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
    network::disconnect();
    dns::restore_resolv_conf();
    std::process::exit(1);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, handle_termination_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_termination_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, handle_termination_signal as *const () as libc::sighandler_t);
    }
}

struct TerminalGuard;
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
    }
}

pub fn run(profile: String) -> Result<()> {
    torrc::ensure_exists()?;
    install_signal_handlers();

    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
        network::disconnect();
        dns::restore_resolv_conf();
        orig_hook(panic_info);
    }));

    // Start from a clean slate. If a previous session died without cleaning
    // up (SIGKILL, power loss, terminal closed), its chains — including the
    // fail-closed egress guard — are still loaded: the network is dead, and
    // the "before tunnel" baseline IP below would be measured through Tor
    // instead of directly. Clear that first (restoring the old snapshot,
    // which is the true pre-torjet state), then discard whatever snapshot
    // is left so the new one reflects the firewall as it is right now —
    // a stale snapshot from days ago would otherwise be restored on quit
    // and wipe any rules added since.
    let stale = network::current_status();
    if stale.tunnel_chain_active || stale.protoblock_active || stale.egress_guard_active || stale.ipv6_blocked {
        eprintln!("torjet: clearing leftover firewall rules from a previous session...");
        network::disconnect();
    }
    dns::restore_resolv_conf();
    process::kill_torjet_tor_processes();
    network::discard_snapshot();
    network::snapshot_full_ruleset();

    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen)?;
    let _guard = TerminalGuard;
    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;

    let result = run_app(&mut terminal, profile);

    drop(_guard);
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

/// Commands sent to the control-port monitor thread.
enum ControlCmd {
    NewIdentity,
}

/// Events sent back from the control-port monitor thread. All ControlPort
/// I/O (GETINFO traffic, circuit-status, SIGNAL NEWNYM) happens on that
/// thread now — nothing in this enum's producer ever runs on the render
/// thread, so a stuck/slow control socket can no longer freeze the TUI.
enum ControlEvent {
    Traffic(u64, u64),
    CircuitRoute(String),
    IdentityOk,
    IdentityErr(String),
}

/// Owns its own ControlClient and polls it on a fixed schedule. Only runs
/// its socket calls while `tor_running` is true; otherwise it just waits
/// on the command channel so it doesn't spin. Exits when `shutdown` is
/// set. This thread is intentionally never joined — the process exiting
/// takes it down with it, and joining would reintroduce the exact hang
/// risk (waiting on a thread that might be blocked in a socket read)
/// that this refactor removes.
fn spawn_control_monitor(
    tor_running: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    cmd_rx: Receiver<ControlCmd>,
    event_tx: std::sync::mpsc::Sender<ControlEvent>,
) {
    std::thread::spawn(move || {
        let mut client: Option<control::ControlClient> = None;
        let mut last_circuit_check = Instant::now()
            .checked_sub(Duration::from_secs(15))
            .unwrap_or_else(Instant::now);

        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }

            if !tor_running.load(Ordering::Relaxed) {
                client = None;
                // Park here (bounded) instead of busy-looping while Tor is
                // down; still wakes promptly for a command or shutdown.
                if let Ok(ControlCmd::NewIdentity) = cmd_rx.recv_timeout(Duration::from_millis(300)) {
                    let _ = event_tx.send(ControlEvent::IdentityErr("tor isn't running".into()));
                }
                continue;
            }

            if client.is_none() {
                client = control::ControlClient::connect().ok();
                if client.is_none() {
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
            }

            // Handle any pending command first, without blocking.
            if let Ok(ControlCmd::NewIdentity) = cmd_rx.try_recv() {
                if let Some(c) = client.as_mut() {
                    match c.new_identity() {
                        Ok(()) => {
                            let _ = event_tx.send(ControlEvent::IdentityOk);
                        }
                        Err(e) => {
                            let _ = event_tx.send(ControlEvent::IdentityErr(e.to_string()));
                            client = None;
                            continue;
                        }
                    }
                }
            }

            if let Some(c) = client.as_mut() {
                match c.get_traffic() {
                    Ok((read, written)) => {
                        let _ = event_tx.send(ControlEvent::Traffic(read, written));
                    }
                    Err(_) => {
                        // Connection went bad (tor restarted, etc.) — drop
                        // it so the next loop iteration reconnects cleanly.
                        client = None;
                        continue;
                    }
                }
            }

            if last_circuit_check.elapsed() >= Duration::from_secs(15) {
                last_circuit_check = Instant::now();
                if let Some(c) = client.as_mut() {
                    if let Ok(Some(route)) = c.get_circuit_route() {
                        let _ = event_tx.send(ControlEvent::CircuitRoute(route));
                    }
                }
            }

            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

fn spawn_bridge_probe(
    bridges: Vec<torrc::BridgeLine>,
    tx: std::sync::mpsc::Sender<Vec<crate::app::BridgeStatus>>,
) {
    if bridges.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let statuses: Vec<crate::app::BridgeStatus> = std::thread::scope(|s| {
            let handles: Vec<_> = bridges
                .iter()
                .map(|b| {
                    s.spawn(move || {
                        let res = crate::cli_cmds::probe_bridge_reachability(&b.address, Duration::from_millis(2500));
                        crate::app::BridgeStatus {
                            line: b.address.clone(),
                            transport: b.transport.clone(),
                            ok: res.is_ok(),
                            latency_ms: res.ok().map(|ms| ms as u64),
                        }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let _ = tx.send(statuses);
    });
}

fn run_app(terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>, profile: String) -> Result<()> {
    let mut app = App::new(profile);
    app.bridges = torrc::parse_bridges().unwrap_or_default();
    app.bridge_status = app
        .bridges
        .iter()
        .map(|b| crate::app::BridgeStatus {
            line: b.address.clone(),
            transport: b.transport.clone(),
            ok: true,
            latency_ms: None,
        })
        .collect();

    let (bridge_status_tx, bridge_status_rx) = channel::<Vec<crate::app::BridgeStatus>>();
    spawn_bridge_probe(app.bridges.clone(), bridge_status_tx.clone());

    // Baseline "before tunnel" IP, best-effort — run in the background so
    // the TUI's first frame isn't blocked on a network round-trip (this
    // curl call can take up to 8s, which used to freeze startup itself).
    let (before_ip_tx, before_ip_rx) = channel::<ipcheck::IpInfo>();
    std::thread::spawn(move || {
        if let Ok(info) = ipcheck::lookup_direct() {
            let _ = before_ip_tx.send(info);
        }
    });

    let (log_tx, log_rx) = channel::<String>();
    let mut tor_proc: Option<process::TorProcess> = None;
    let mut tunnel_up = false;
    let mut dns_forwarder: Option<dns::DnsForwarder> = None;

    // Control-port polling now lives entirely on its own thread (see
    // spawn_control_monitor) so a stuck/slow ControlPort socket can never
    // block terminal.draw()/event::poll() on the render thread.
    let tor_running = Arc::new(AtomicBool::new(false));
    let ctrl_shutdown = Arc::new(AtomicBool::new(false));
    let (ctrl_cmd_tx, ctrl_cmd_rx) = channel::<ControlCmd>();
    let (ctrl_event_tx, ctrl_event_rx) = channel::<ControlEvent>();
    spawn_control_monitor(
        tor_running.clone(),
        ctrl_shutdown.clone(),
        ctrl_cmd_rx,
        ctrl_event_tx,
    );

    let mut last_tick = Instant::now();
    let mut last_ip_check = Instant::now();
    let mut last_bridge_probe = Instant::now();
    let mut last_traffic_sample: Option<(u64, u64, Instant)> = None;
    let (verify_tx, verify_rx) = channel::<(Result<ipcheck::IpInfo, String>, Option<bool>)>();
    let mut verify_in_flight = false;

    // Monotonic request id for the IP popup lookup. Each keypress of `i`
    // bumps this and tags the background lookup with it; results tagged
    // with a stale id are dropped on arrival instead of overwriting a
    // newer one that happened to finish first.
    let mut ip_popup_request_id: u64 = 0;
    let (popup_tx, popup_rx) = channel::<(u64, Result<ipcheck::IpInfo, String>)>();

    let (health_tx, health_rx) = channel::<Vec<health::Check>>();
    let (security_tx, security_rx) = channel::<Result<Vec<crate::security::Finding>, String>>();
    let mut last_health_check = Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(Instant::now);

    // BUG FIX: this is the single biggest cause of "hangs right at
    // ctrl+z". `process::spawn()` — previously called directly, on the
    // render thread, from the ctrl+z handler below — runs
    // `prepare_dirs()` (three `chown -R` calls) and then
    // `clear_conflicting_tor()` *before tor even starts*:
    // `clear_conflicting_tor()` runs up to two `systemctl stop` calls
    // (stopping a live distro `tor`/`tor@default` unit can legitimately
    // take several seconds — or far longer if systemd/D-Bus is under
    // load or the unit's own shutdown is slow), then polls up to 30
    // times (100ms apart, so up to 3s) with 4 `ss` calls each. All of
    // that used to block terminal.draw()/event::poll() completely, and
    // it happens at the exact moment the key is pressed — this matches
    // the reported symptom far more directly than anything else in this
    // file. Moved to a background thread; `std::process::Child` (inside
    // `TorProcess`) is `Send`, so it's fine to hand back over a channel.
    let (tor_start_tx, tor_start_rx) = channel::<Result<process::TorProcess, String>>();
    let mut tor_start_in_flight = false;

    // BUG FIX: enabling/disabling the tunnel runs a few dozen `iptables`/
    // `ip6tables`/`sudo`/`curl` subprocess spawns back-to-back (transparent
    // redirect + protocol block + IPv6 block + egress guard + DNS
    // takeover). toggle_tunnel() used to run this entirely
    // on the render thread, synchronously — every other slow operation in
    // this file (health, security scans, IP lookups, even ControlPort I/O)
    // was already moved off this thread for exactly this reason, but the
    // tunnel toggle itself was missed. On real hardware this is easily a
    // second or more of a fully frozen TUI (terminal.draw()/event::poll()
    // both blocked). Moved to a background thread + channel, same pattern
    // as everything else here.
    let (tunnel_tx, tunnel_rx) = channel::<TunnelOpResult>();
    let mut tunnel_op_in_flight = false;

    // BUG FIX: everything below used to use `?` directly in run_app, so any
    // terminal error (draw/poll/read failing because the tty went away, an
    // SSH drop, EIO) returned from the function immediately and skipped the
    // cleanup at the bottom — leaving the egress guard + redirect rules up
    // (network dead), resolv.conf overridden, and tor running. The loop now
    // runs inside a closure so its result is captured and the cleanup after
    // it runs no matter how the loop ended.
    let loop_result: Result<()> = (|| -> Result<()> {
    loop {
        if SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
            break;
        }
        terminal.draw(|f| crate::ui::draw(f, &app))?;

        // Drain any pending log lines without blocking the UI.
        drain_logs(&log_rx, &mut app);

        // Drain control-port events (traffic + circuit route + identity
        // acks) pushed by the monitor thread. Fully drain each frame so a
        // burst doesn't lag a frame behind.
        loop {
            match ctrl_event_rx.try_recv() {
                Ok(ControlEvent::Traffic(read, written)) => {
                    app.total_down_bytes = read;
                    app.total_up_bytes = written;
                    let now = Instant::now();
                    if let Some((prev_read, prev_written, prev_time)) = last_traffic_sample {
                        let dt = prev_time.elapsed().as_secs_f64().max(0.001);
                        let down_kbps = (read.saturating_sub(prev_read) as f64 / 1024.0) / dt;
                        let up_kbps = (written.saturating_sub(prev_written) as f64 / 1024.0) / dt;
                        app.push_speed_sample(down_kbps, up_kbps);
                    }
                    last_traffic_sample = Some((read, written, now));
                }
                Ok(ControlEvent::CircuitRoute(route)) => {
                    app.circuit_route = Some(route);
                }
                Ok(ControlEvent::IdentityOk) => {
                    app.last_identity_request = Some(Instant::now());
                    app.push_log("torjet: new identity requested — fresh circuits being built".into());
                }
                Ok(ControlEvent::IdentityErr(e)) => {
                    app.push_log(format!("torjet: new identity request failed: {e}"));
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }

        // BUG FIX (design change, explicitly requested): the tunnel used
        // to enable itself automatically the instant Tor finished
        // bootstrapping — no user action involved. That auto-enable block
        // used to live right here. Even after fixing it to be a genuine
        // one-shot (see git history / prior session notes), it's still an
        // action the user didn't take, firing on its own the moment a
        // background condition became true — which is exactly what read
        // as "ctrl+x runs by itself" from the outside, since it does the
        // same thing ctrl+x does. Removed entirely: the tunnel now only
        // ever enables when the user explicitly presses ctrl+x (see the
        // key handler below), once Tor has finished bootstrapping.

        if let Ok(info) = before_ip_rx.try_recv() {
            app.before_ip = Some(info);
        }

        if let Ok(statuses) = bridge_status_rx.try_recv() {
            app.bridge_status = statuses;
        }

        if let Ok((id, result)) = popup_rx.try_recv() {
            if id == ip_popup_request_id {
                app.ip_popup_loading = false;
                if let Ok(info) = result {
                    app.public_ip = Some(info);
                }
                // On error, leave whatever was already shown (if anything)
                // — the popup itself doesn't need its own error UI here.
            }
            // else: a stale lookup from a previous `i` press — discard it.
        }

        if let Ok(results) = security_rx.try_recv() {
            app.security.running = false;
            match results {
                Ok(v) => { app.security.error = None; app.security.results = v; }
                Err(e) => { app.security.error = Some(e); app.security.results.clear(); }
            }
        }

        if let Ok(results) = health_rx.try_recv() {
            app.health.running = false;
            app.health.results = results;
        }

        if let Ok(result) = tor_start_rx.try_recv() {
            tor_start_in_flight = false;
            match result {
                Ok(proc) => {
                    tor_proc = Some(proc);
                    // See the same fix in the old toggle_tor(): this is
                    // what lets the control-port monitor thread connect
                    // at all.
                    tor_running.store(true, Ordering::Relaxed);
                }
                Err(e) => {
                    app.tor_state = TorState::Stopped;
                    app.push_log(format!("torjet: failed to start tor: {e}"));
                }
            }
        }

        if let Ok(result) = tunnel_rx.try_recv() {
            tunnel_op_in_flight = false;
            match result {
                TunnelOpResult::Enabled(fwd, logs) => {
                    dns_forwarder = Some(fwd);
                    tunnel_up = true;
                    app.tunnel_active = true;
                    for line in logs {
                        app.push_log(line);
                    }
                    // Don't make the user wait up to 20s for the periodic
                    // check — verify right away.
                    last_ip_check = Instant::now()
                        .checked_sub(Duration::from_secs(21))
                        .unwrap_or_else(Instant::now);
                }
                TunnelOpResult::EnableFailed(logs) => {
                    for line in logs {
                        app.push_log(line);
                    }
                }
                TunnelOpResult::Disabled(logs) => {
                    for line in logs {
                        app.push_log(line);
                    }
                }
            }
        }

        if let Ok((result, tor_confirmed)) = verify_rx.try_recv() {
            verify_in_flight = false;
            if app.tunnel_active {
                match result {
                    Ok(info) => {
                        // BUG FIX: with no pre-tunnel baseline (startup lookup
                        // failed/offline) this used to default to `true`, so
                        // "Tunnel verified" was shown with no evidence at
                        // all. Without a baseline, only an independent
                        // confirmation that the exit is a Tor relay counts.
                        let has_baseline = app.before_ip.is_some();
                        let changed = match app.before_ip.as_ref() {
                            Some(b) => b.ip != info.ip,
                            None => tor_confirmed == Some(true),
                        };
                        app.tunnel_verified = changed;
                        app.public_ip = Some(info);
                        if !changed {
                            if has_baseline {
                                app.push_log("torjet: WARNING — public IP unchanged through the tunnel; transparent redirect may not be working".into());
                            } else {
                                app.push_log("torjet: tunnel NOT verified — no pre-tunnel baseline IP and check.torproject.org did not confirm a Tor exit".into());
                            }
                        }
                    }
                    Err(e) => {
                        app.tunnel_verified = false;
                        app.push_log(format!("torjet: tunnel verification failed — transparent redirect isn't passing traffic: {e}"));
                    }
                }
            }
        }

        if event::poll(Duration::from_millis(150))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                if app.security.input_mode {
                    match key.code {
                        KeyCode::Enter => {
                            let target = app.security.target.trim().to_string();
                            let target_for_scan = target.clone();
                            app.security.input_mode = false;
                            if target.is_empty() {
                                app.security.error = Some("target is empty".into());
                            } else if app.security.running {
                                app.security.error = Some("a scan is already running".into());
                            } else {
                                app.security.results.clear();
                                app.security.error = None;
                                app.security.running = true;
                                let tx = security_tx.clone();
                                std::thread::spawn(move || {
                                    let result = crate::security::scan(&target_for_scan, Duration::from_millis(350))
                                        .map_err(|e| format!("{e:#}"));
                                    let _ = tx.send(result);
                                });
                                app.push_log(format!("torjet: security lab scan started for {target}"));
                            }
                        }
                        KeyCode::Esc => { app.security.input_mode = false; app.security.target.clear(); }
                        KeyCode::Backspace => { app.security.target.pop(); }
                        KeyCode::Char(c) if app.security.target.len() < 45 => { app.security.target.push(c); }
                        _ => {}
                    }
                    continue;
                }
                match (key.code, key.modifiers) {
                    (KeyCode::Char('q'), _) => break,
                    (KeyCode::Char('c'), KeyModifiers::CONTROL) => break,
                    (KeyCode::Char('z'), KeyModifiers::CONTROL) => {
                        if let Some(mut proc) = tor_proc.take() {
                            // Stopping is cheap (SIGKILL + wait) — kept
                            // synchronous, same as before.
                            tor_running.store(false, Ordering::Relaxed);
                            proc.kill();
                            app.tor_state = TorState::Stopped;
                            app.bootstrap_pct = 0;
                            app.tor_started_at = None;
                            app.push_log("torjet: tor stopped".into());
                        } else if tor_start_in_flight {
                            app.push_log("torjet: tor is already starting...".into());
                        } else {
                            tor_start_in_flight = true;
                            app.tor_state = TorState::Starting;
                            app.push_log("torjet: starting tor...".into());
                            let tx = tor_start_tx.clone();
                            let ltx = log_tx.clone();
                            std::thread::spawn(move || {
                                let _ = tx.send(process::spawn(ltx).map_err(|e| e.to_string()));
                            });
                        }
                    }
                    (KeyCode::Char('x'), KeyModifiers::CONTROL) => {
                        if tunnel_op_in_flight {
                            app.push_log("torjet: a tunnel operation is already in progress...".into());
                        } else if !tunnel_up && app.tor_state != TorState::Running {
                            app.push_log(
                                "torjet: cannot enable tunnel yet — Tor isn't fully bootstrapped (press ctrl+z to start it, wait for 100%)".into(),
                            );
                        } else if tunnel_up {
                            tunnel_op_in_flight = true;
                            // Drop the forwarder here on the render thread —
                            // this just flips an atomic and returns, it's
                            // not the expensive part — before the actual
                            // iptables teardown runs in the background.
                            dns_forwarder = None;
                            tunnel_up = false;
                            app.tunnel_active = false;
                            let tx = tunnel_tx.clone();
                            std::thread::spawn(move || {
                                let _ = tx.send(perform_tunnel_disable());
                            });
                        } else {
                            tunnel_op_in_flight = true;
                            let tx = tunnel_tx.clone();
                            std::thread::spawn(move || {
                                let _ = tx.send(perform_tunnel_enable());
                            });
                        }
                    }
                    (KeyCode::Char('n'), KeyModifiers::CONTROL) => {
                        // Fire-and-forget: the monitor thread owns the
                        // actual control connection now, so this can never
                        // stall the render loop even if the control port
                        // is momentarily unresponsive.
                        if ctrl_cmd_tx.send(ControlCmd::NewIdentity).is_err() {
                            app.push_log("torjet: control monitor thread is gone — cannot request new identity".into());
                        }
                    }
                    (KeyCode::Tab, _) => {
                        cycle_profile(&mut app);
                    }
                    (KeyCode::Char('v'), KeyModifiers::CONTROL) => {
                        edit_torrc(terminal)?;
                        app.bridges = torrc::parse_bridges().unwrap_or_default();
                        spawn_bridge_probe(app.bridges.clone(), bridge_status_tx.clone());
                    }
                    (KeyCode::Char('i'), _) => {
                        app.show_ip_popup = !app.show_ip_popup;
                        if app.show_ip_popup {
                            app.ip_popup_loading = true;
                            ip_popup_request_id += 1;
                            let this_id = ip_popup_request_id;
                            let tunnel_active = app.tunnel_active;
                            let tx = popup_tx.clone();
                            std::thread::spawn(move || {
                                let result = if tunnel_active {
                                    ipcheck::lookup_via_transparent_tunnel()
                                } else {
                                    ipcheck::lookup_direct()
                                }
                                .map_err(|e| e.to_string());
                                let _ = tx.send((this_id, result));
                            });
                        }
                    }
                    (KeyCode::Char('p'), _) | (KeyCode::Char('P'), _) => {
                        app.security.show_popup = !app.security.show_popup;
                        if app.security.show_popup {
                            app.security.input_mode = true;
                            app.security.target.clear();
                            app.security.error = None;
                            app.security.results.clear();
                        } else {
                            app.security.input_mode = false;
                        }
                    }
                    (KeyCode::Char('h'), _) | (KeyCode::Char('H'), _) => {
                        app.health.show_popup = !app.health.show_popup;
                        if app.health.show_popup && !app.health.running {
                            app.health.running = true;
                            let tx = health_tx.clone();
                            let before_ip = app.before_ip.as_ref().map(|b| b.ip.clone());
                            std::thread::spawn(move || {
                                let results = health::run(before_ip.as_deref());
                                let _ = tx.send(results);
                            });
                        }
                    }
                    (KeyCode::Up, _) => {
                        app.log_scroll = (app.log_scroll + 1).min(app.logs.len().saturating_sub(1));
                    }
                    (KeyCode::Down, _) => {
                        app.log_scroll = app.log_scroll.saturating_sub(1);
                    }
                    (KeyCode::PageUp, _) => {
                        app.log_scroll = (app.log_scroll + 10).min(app.logs.len().saturating_sub(1));
                    }
                    (KeyCode::PageDown, _) => {
                        app.log_scroll = app.log_scroll.saturating_sub(10);
                    }
                    (KeyCode::Home, _) => {
                        app.log_scroll = app.logs.len().saturating_sub(1);
                    }
                    (KeyCode::End, _) => {
                        app.log_scroll = 0;
                    }
                    (KeyCode::Esc, _) => {
                        if app.health.show_popup {
                            app.health.show_popup = false;
                        } else if app.security.show_popup {
                            app.security.show_popup = false;
                        } else if app.show_ip_popup {
                            app.show_ip_popup = false;
                        } else {
                            app.log_scroll = 0;
                        }
                    }
                    _ => {}
                }
            }
        }

        // Refresh the read-only health model in the background. This keeps
        // the dashboard live without blocking the TUI on shell commands or
        // the Tor control socket.
        //
        // BUG FIX / footprint reduction: a full health pass fires two real
        // external requests through Tor (SOCKS + transparent path) plus a
        // ControlPort circuit query. Running that unconditionally every 4s
        // for the entire lifetime of the TUI generated constant background
        // Tor traffic even when nobody was looking at the health popup —
        // needless noise for a tool whose whole point is a minimal,
        // predictable footprint, and it competed for the same external
        // endpoints the on-demand 'h' check and periodic IP verification
        // use. Only auto-refresh while the popup is actually open; the
        // explicit 'h' keypress above still runs one immediately either
        // way.
        if app.health.show_popup && last_health_check.elapsed() >= Duration::from_secs(4) && !app.health.running {
            last_health_check = Instant::now();
            app.health.running = true;
            let tx = health_tx.clone();
            let before_ip = app.before_ip.as_ref().map(|b| b.ip.clone());
            std::thread::spawn(move || {
                let results = health::run(before_ip.as_deref());
                let _ = tx.send(results);
            });
        }

        // Periodic housekeeping (~every tick). Nothing in here touches a
        // socket anymore — control-port I/O is entirely on the monitor
        // thread — so this block can never stall terminal.draw().
        if last_tick.elapsed() >= Duration::from_millis(1000) {
            last_tick = Instant::now();

            if app.tor_state != TorState::Running {
                app.push_speed_sample(0.0, 0.0);
                last_traffic_sample = None;
                app.circuit_route = None;
            }

            if let Some(proc) = tor_proc.as_mut() {
                if let Some(status) = proc.try_wait() {
                    app.push_log(format!("torjet: tor exited ({status})"));
                    app.tor_state = TorState::Stopped;
                    app.tor_started_at = None;
                    tor_proc = None;
                    tor_running.store(false, Ordering::Relaxed);
                }
            }

            if last_bridge_probe.elapsed() >= Duration::from_secs(30) && !app.bridges.is_empty() {
                last_bridge_probe = Instant::now();
                spawn_bridge_probe(app.bridges.clone(), bridge_status_tx.clone());
            }
        }

        if app.tunnel_active && app.tor_state == TorState::Running
            && !verify_in_flight
            && last_ip_check.elapsed() >= Duration::from_secs(20)
        {
            last_ip_check = Instant::now();
            verify_in_flight = true;
            let tx = verify_tx.clone();
            let have_baseline = app.before_ip.is_some();
            std::thread::spawn(move || {
                let result = ipcheck::lookup_via_transparent_tunnel().map_err(|e| e.to_string());
                // Only spend the extra Tor request when we have no baseline.
                let tor_confirmed = if result.is_ok() && !have_baseline {
                    ipcheck::confirm_tor_exit()
                } else {
                    None
                };
                let _ = tx.send((result, tor_confirmed));
            });
        }
    }
    Ok(())
    })();

    // Stop the control monitor thread and let its connection drop; we
    // intentionally don't wait/join on it (see spawn_control_monitor).
    ctrl_shutdown.store(true, Ordering::Relaxed);

    // BUG FIX: a background tor-start / tunnel-enable can still be running
    // when the user quits (ctrl+z or ctrl+x, then q right away). Cleanup
    // used to run immediately, concurrently with that thread — which then
    // carried on installing iptables rules / spawning tor AFTER the
    // teardown, and the process exit left them behind (egress guard up
    // with no tunnel = dead network, or an orphaned tor). Wait for those
    // operations to finish (bounded) so the teardown really is last.
    if tor_start_in_flight {
        if let Ok(Ok(proc)) = tor_start_rx.recv_timeout(Duration::from_secs(20)) {
            tor_proc = Some(proc);
        }
    }
    if tunnel_op_in_flight {
        let _ = tunnel_rx.recv_timeout(Duration::from_secs(30));
    }

    if let Some(mut proc) = tor_proc {
        proc.kill();
    }
    process::kill_torjet_tor_processes();
    drop(dns_forwarder);
    dns::restore_resolv_conf();
    network::disconnect();

    loop_result
}

fn drain_logs(rx: &Receiver<String>, app: &mut App) {
    loop {
        match rx.try_recv() {
            Ok(line) => app.push_log(line),
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => break,
        }
    }
}

/// Result of a background tunnel enable/disable operation (see the
/// `tunnel_tx`/`tunnel_rx` comment in `run_app` for why this doesn't run
/// on the render thread anymore).
enum TunnelOpResult {
    Enabled(dns::DnsForwarder, Vec<String>),
    EnableFailed(Vec<String>),
    Disabled(Vec<String>),
}

/// Runs entirely off the render thread. Every step here is a subprocess
/// spawn (`iptables`, `ip6tables`, `sudo`, `curl`) or filesystem I/O —
/// individually fast, but two-to-three dozen of them back-to-back is
/// enough to freeze a UI thread for well over a second.
fn perform_tunnel_enable() -> TunnelOpResult {
    let mut logs = Vec::new();
    match network::enable_transparent_proxy() {
        Ok(()) => {
            let setup = network::enable_protocol_block()
                .and_then(|_| network::enable_ipv6_block())
                .and_then(|_| network::enable_egress_guard());
            match setup {
                Ok(()) => match dns::override_resolv_conf().and_then(|_| dns::DnsForwarder::start()) {
                    Ok(fwd) => {
                        // Do not claim ACTIVE until every kernel hook is
                        // actually present. The health screen performs the
                        // external path test afterwards.
                        let state = network::current_status();
                        if state.tunnel_chain_active
                            && state.protoblock_active
                            && state.egress_guard_active
                            && state.ipv6_blocked
                        {
                            logs.push("torjet: tunnel ACTIVE — TCP -> 9040, DNS -> 5353, non-Tor UDP/ICMP blocked, IPv6 blocked".into());
                            logs.push("torjet: verifying real traffic path before declaring protection".into());
                            TunnelOpResult::Enabled(fwd, logs)
                        } else {
                            drop(fwd);
                            dns::restore_resolv_conf();
                            network::disconnect();
                            logs.push("torjet: kernel protection incomplete; tunnel rolled back".into());
                            TunnelOpResult::EnableFailed(logs)
                        }
                    }
                    Err(e) => {
                        dns::restore_resolv_conf();
                        network::disconnect();
                        logs.push(format!("torjet: DNS setup failed; tunnel rolled back: {e}"));
                        TunnelOpResult::EnableFailed(logs)
                    }
                },
                Err(e) => {
                    network::disconnect();
                    logs.push(format!("torjet: leak-protection setup failed; tunnel rolled back: {e}"));
                    TunnelOpResult::EnableFailed(logs)
                }
            }
        }
        Err(e) => {
            logs.push(format!("torjet: failed to enable tunnel: {e}"));
            TunnelOpResult::EnableFailed(logs)
        }
    }
}

/// Runs entirely off the render thread. The caller has already dropped
/// `dns_forwarder` (cheap, just flips an atomic) before spawning this —
/// only the actual iptables teardown and resolv.conf restore happen here.
fn perform_tunnel_disable() -> TunnelOpResult {
    network::teardown(); // also tears down the protocol block
    network::disable_ipv6_block();
    dns::restore_resolv_conf();
    TunnelOpResult::Disabled(vec![
        "torjet: tunnel disabled — traffic no longer redirected, DNS restored".into(),
    ])
}

fn cycle_profile(app: &mut App) {
    let idx = PROFILES.iter().position(|p| *p == app.profile).unwrap_or(0);
    let next = PROFILES[(idx + 1) % PROFILES.len()];
    app.profile = next.to_string();
    app.push_log(format!("torjet: switched profile -> {next}"));
}

fn edit_torrc(terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>) -> Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;

    let editor = std::env::var("EDITOR").unwrap_or_else(|_| "nano".to_string());
    let _ = std::process::Command::new(editor)
        .arg(crate::paths::TORRC_PATH)
        .status();

    enable_raw_mode()?;
    execute!(terminal.backend_mut(), EnterAlternateScreen)?;
    terminal.clear()?;
    Ok(())
}
