//! Unified background engine (`DaemonCore`) shared between headless `torjet daemon`
//! and standalone interactive TUI mode. Owns Tor supervision, nftables/iptables
//! firewall, caching DNS forwarder, ControlPort telemetry, auto-failover
//! watchdog, `/etc/resolv.conf` tamper protection, and Unix-socket IPC.

use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::config::TorjetConfig;
use crate::control::{CircuitInfo, ControlClient, StreamInfo};
use crate::dns::{self, DnsForwarder, DnsQueryEntry};
use crate::health;
use crate::ipc::{
    peer_uid, AppCgroupMode, BridgeStatus, DaemonSnapshot, IpcRequest, IpcResponse, TorState,
    TunnelState,
};
use crate::ipcheck::{self, IpInfo};
use crate::network::{self, FirewallBackend, FirewallMode};
use crate::paths::{
    CGROUP_BYPASS_DIR, CGROUP_TUNNEL_DIR, DAEMON_PID_PATH, IPC_SOCKET_PATH, ONION_DIR, RUN_DIR,
};
use crate::process::{self, TorProcess};
use crate::torrc::{self, FetchedBridge};

const MAX_LOG_LINES: usize = 500;
const SPARKLINE_LEN: usize = 60;

static DAEMON_SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn daemon_sig_handler(_sig: libc::c_int) {
    DAEMON_SIGNAL_STOP.store(true, Ordering::SeqCst);
}

pub struct DaemonState {
    pub config: TorjetConfig,
    pub tor_proc: Option<TorProcess>,
    pub tor_state: TorState,
    pub tor_started_at: Option<Instant>,
    pub tor_boot_attempt_at: Option<Instant>,
    pub tunnel_state: TunnelState,
    pub tunnel_active: bool,
    pub tunnel_verified: bool,
    pub want_tunnel_after_tor: bool,
    pub app_tunnel_active: bool,
    pub dns_forwarder: Option<DnsForwarder>,
    pub dns_active_ip: Option<String>,
    pub bootstrap_pct: u8,
    pub bootstrap_msg: String,
    pub down_history: VecDeque<f64>,
    pub up_history: VecDeque<f64>,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub total_down_bytes: u64,
    pub total_up_bytes: u64,
    pub before_ip: Option<IpInfo>,
    pub public_ip: Option<IpInfo>,
    pub circuit_route: Option<String>,
    pub circuits: Vec<CircuitInfo>,
    pub streams: Vec<StreamInfo>,
    pub bridges: Vec<BridgeStatus>,
    pub active_bridge_ip: Option<String>,
    pub logs: VecDeque<String>,
    pub audit_running: bool,
    pub audit_results: Vec<health::Check>,
    pub ip_checking: bool,
    pub moat_loading: bool,
    pub moat_items: Vec<FetchedBridge>,
    pub moat_error: Option<String>,
    pub moat_testing: bool,
    pub moat_latencies: Vec<Option<Result<u64, String>>>,
    pub moat_epoch: u64,
    pub last_identity_request: Option<Instant>,
    pub verify_epoch: u64,
    pub direct_ip_epoch: u64,
    pub firewall_backend: String,
    pub is_daemon: bool,
}

impl DaemonState {
    fn new(config: TorjetConfig, is_daemon: bool) -> Self {
        let bridges = initial_bridge_statuses(&config);
        let backend = FirewallBackend::resolve(&config.general.firewall_backend).as_str().to_string();
        Self {
            config,
            tor_proc: None,
            tor_state: TorState::Stopped,
            tor_started_at: None,
            tor_boot_attempt_at: None,
            tunnel_state: TunnelState::Inactive,
            tunnel_active: false,
            tunnel_verified: false,
            want_tunnel_after_tor: false,
            app_tunnel_active: false,
            dns_forwarder: None,
            dns_active_ip: None,
            bootstrap_pct: 0,
            bootstrap_msg: String::new(),
            down_history: VecDeque::with_capacity(SPARKLINE_LEN),
            up_history: VecDeque::with_capacity(SPARKLINE_LEN),
            rx_bps: 0.0,
            tx_bps: 0.0,
            total_down_bytes: 0,
            total_up_bytes: 0,
            before_ip: None,
            public_ip: None,
            circuit_route: None,
            circuits: Vec::new(),
            streams: Vec::new(),
            bridges,
            active_bridge_ip: None,
            logs: VecDeque::with_capacity(MAX_LOG_LINES),
            audit_running: false,
            audit_results: Vec::new(),
            ip_checking: false,
            moat_loading: false,
            moat_items: Vec::new(),
            moat_error: None,
            moat_testing: false,
            moat_latencies: Vec::new(),
            moat_epoch: 0,
            last_identity_request: None,
            verify_epoch: 0,
            direct_ip_epoch: 0,
            firewall_backend: backend,
            is_daemon,
        }
    }

    pub fn push_log(&mut self, line: String) -> bool {
        let mut just_bootstrapped = false;
        for part in line.lines() {
            let single = part.trim_end_matches('\r');
            if single.is_empty() {
                continue;
            }
            if single.contains("new bridge descriptor ") {
                if let Some((_, after)) = single.rsplit_once(" at ") {
                    let ip_tok = after.split_whitespace().next().unwrap_or("");
                    if ip_tok.parse::<std::net::IpAddr>().is_ok() {
                        self.active_bridge_ip = Some(ip_tok.to_string());
                    }
                }
            }
            if let Some((pct, msg)) = process::parse_bootstrap(single) {
                self.bootstrap_pct = pct;
                self.bootstrap_msg = msg;
                if pct == 100 {
                    if self.tor_state != TorState::Running {
                        just_bootstrapped = true;
                    }
                    self.tor_state = TorState::Running;
                    if self.tor_started_at.is_none() {
                        self.tor_started_at = Some(Instant::now());
                    }
                    self.tor_boot_attempt_at = None;
                } else if pct > 0 {
                    self.tor_state = TorState::Starting;
                }
            }
            if self.logs.len() >= MAX_LOG_LINES {
                self.logs.pop_front();
            }
            self.logs.push_back(single.to_string());
        }
        just_bootstrapped
    }

    pub fn push_speed_sample(&mut self, down_kbps: f64, up_kbps: f64) {
        if self.down_history.len() >= SPARKLINE_LEN {
            self.down_history.pop_front();
        }
        if self.up_history.len() >= SPARKLINE_LEN {
            self.up_history.pop_front();
        }
        self.down_history.push_back(down_kbps);
        self.up_history.push_back(up_kbps);
    }

    pub fn snapshot(&self) -> DaemonSnapshot {
        let dns_queries: Vec<DnsQueryEntry> = self
            .dns_forwarder
            .as_ref()
            .map(DnsForwarder::recent_queries)
            .unwrap_or_default();

        let guard_ip = self
            .circuits
            .iter()
            .find(|c| c.status == "BUILT" && c.purpose == "GENERAL")
            .and_then(|c| c.hops.first())
            .and_then(|h| h.ip.as_deref());
        let active_ip = self.active_bridge_ip.as_deref().or(guard_ip);
        let mut bridges = self.bridges.clone();
        for b in &mut bridges {
            let host = b
                .line
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
                .unwrap_or(b.line.as_str());
            b.active = b.enabled && active_ip.is_some_and(|ip| ip == host);
        }

        DaemonSnapshot {
            tor_state: self.tor_state,
            tunnel_state: self.tunnel_state.clone(),
            tunnel_active: self.tunnel_active,
            tunnel_verified: self.tunnel_verified,
            app_tunnel_active: self.app_tunnel_active,
            bootstrap_pct: self.bootstrap_pct,
            bootstrap_msg: self.bootstrap_msg.clone(),
            uptime_secs: self.tor_started_at.map(|t| t.elapsed().as_secs()),
            rx_bps: self.rx_bps,
            tx_bps: self.tx_bps,
            down_history: self.down_history.iter().copied().collect(),
            up_history: self.up_history.iter().copied().collect(),
            total_down_bytes: self.total_down_bytes,
            total_up_bytes: self.total_up_bytes,
            before_ip: self.before_ip.clone(),
            public_ip: self.public_ip.clone(),
            circuit_route: self.circuit_route.clone(),
            circuits: self.circuits.clone(),
            streams: self.streams.clone(),
            dns_queries,
            bridges,
            audit_running: self.audit_running,
            audit_results: self.audit_results.clone(),
            ip_checking: self.ip_checking,
            moat_loading: self.moat_loading,
            moat_items: self.moat_items.clone(),
            moat_error: self.moat_error.clone(),
            moat_testing: self.moat_testing,
            moat_latencies: self.moat_latencies.clone(),
            moat_epoch: self.moat_epoch,
            logs: self.logs.iter().cloned().collect(),
            last_identity_age_secs: self.last_identity_request.map(|t| t.elapsed().as_secs()),
            active_profile: self.config.general.profile.clone(),
            firewall_backend: self.firewall_backend.clone(),
            dns_active_ip: self.dns_active_ip.clone(),
            onion_hostnames: read_onion_hostnames(&self.config),
            app_procs: process::list_cgroup_apps(),
            is_daemon: self.is_daemon,
        }
    }
}

fn initial_bridge_statuses(cfg: &TorjetConfig) -> Vec<BridgeStatus> {
    cfg.tor
        .bridges
        .iter()
        .filter_map(|entry| {
            torrc::parse_bridge_line(&entry.raw).map(|b| BridgeStatus {
                line: b.address,
                transport: b.transport,
                enabled: entry.enabled,
                ok: true,
                latency_ms: None,
                active: false,
            })
        })
        .collect()
}

fn read_onion_hostnames(cfg: &TorjetConfig) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for fwd in &cfg.onion_services.forwards {
        let name = fwd.name.trim();
        if name.is_empty() || !seen.insert(name.to_string()) {
            continue;
        }
        let path = Path::new(ONION_DIR).join(name).join("hostname");
        if let Ok(host) = fs::read_to_string(path) {
            out.push((name.to_string(), host.trim().to_string()));
        }
    }
    out
}

#[derive(Clone)]
pub struct DaemonCore {
    pub state: Arc<Mutex<DaemonState>>,
    op_lock: Arc<Mutex<()>>,
    pub shutdown: Arc<AtomicBool>,
}

impl DaemonCore {
    pub fn boot(is_daemon: bool) -> Result<Self> {
        let cfg = TorjetConfig::load_or_init()?;
        let _ = process::prepare_dirs();
        let _ = process::ensure_cgroup_dirs();

        // Check if kernel rules are left over from a crashed session or intentional lockdown.
        let persisted_mode = network::read_persisted_mode();
        let kernel_status = network::current_status();
        let has_fw = kernel_status.tunnel_chain_active
            || kernel_status.protoblock_active
            || kernel_status.egress_guard_active
            || kernel_status.ipv6_blocked
            || kernel_status.app_tunnel_active;

        let mut init_state = DaemonState::new(cfg, is_daemon);

        if persisted_mode == FirewallMode::Lockdown && kernel_status.egress_guard_active {
            init_state.tunnel_state = TunnelState::Lockdown;
            init_state.push_log(
                "torjet: detected active LOCKDOWN firewall rules — preserving lockdown state".into(),
            );
        } else {
            if has_fw {
                init_state.push_log(
                    "torjet: clearing leftover firewall rules from an earlier session...".into(),
                );
                network::disconnect();
            }
            if has_fw
                || dns::has_resolv_backup()
                || dns::is_self_contained()
                || dns::has_stale_resolved_loopback()
            {
                dns::restore_resolv_conf();
            }
            process::kill_torjet_tor_processes_graceful();
        }

        let core = Self {
            state: Arc::new(Mutex::new(init_state)),
            op_lock: Arc::new(Mutex::new(())),
            shutdown: Arc::new(AtomicBool::new(false)),
        };

        core.spawn_baseline_ip_lookup();
        core.spawn_bridge_probe();
        core.spawn_control_and_watchdog_loop();
        core.spawn_ipc_server()?;

        Ok(core)
    }

    pub fn snapshot(&self) -> DaemonSnapshot {
        self.state.lock().unwrap().snapshot()
    }

    pub fn spawn_baseline_ip_lookup(&self) {
        let core = self.clone();
        let epoch = self.state.lock().unwrap().direct_ip_epoch;
        thread::spawn(move || {
            if let Ok(info) = ipcheck::lookup_direct() {
                let mut st = core.state.lock().unwrap();
                let busy = st.tunnel_active
                    || matches!(
                        st.tunnel_state,
                        TunnelState::Enabling
                            | TunnelState::Lockdown
                            | TunnelState::Verifying { .. }
                    );
                if st.direct_ip_epoch == epoch && !busy {
                    if st.before_ip.is_none() {
                        st.before_ip = Some(info.clone());
                    }
                    st.public_ip = Some(info);
                }
            }
        });
    }

    pub fn spawn_bridge_probe(&self) {
        let entries = self.state.lock().unwrap().config.tor.bridges.clone();
        let parsed: Vec<(bool, torrc::BridgeLine)> = entries
            .iter()
            .filter_map(|e| torrc::parse_bridge_line(&e.raw).map(|b| (e.enabled, b)))
            .collect();
        if parsed.is_empty() {
            self.state.lock().unwrap().bridges.clear();
            return;
        }
        let core = self.clone();
        thread::spawn(move || {
            let statuses: Vec<BridgeStatus> = thread::scope(|s| {
                let handles: Vec<_> = parsed
                    .iter()
                    .map(|(enabled, b)| {
                        s.spawn(move || {
                            let target = b.probe_target();
                            let res = crate::cli_cmds::probe_bridge_reachability(
                                &target,
                                Duration::from_millis(2500),
                            );
                            BridgeStatus {
                                line: b.address.clone(),
                                transport: b.transport.clone(),
                                enabled: *enabled,
                                ok: res.is_ok(),
                                latency_ms: res.ok().map(|ms| ms as u64),
                                active: false,
                            }
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            core.state.lock().unwrap().bridges = statuses;
        });
    }

    pub fn start_tor_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            let _guard = core.op_lock.lock().unwrap();
            let cfg = {
                let mut st = core.state.lock().unwrap();
                if matches!(st.tor_state, TorState::Running | TorState::Starting) && st.tor_proc.is_some() {
                    return;
                }
                st.tor_state = TorState::Starting;
                st.bootstrap_pct = 0;
                st.bootstrap_msg = "starting tor...".into();
                st.tor_boot_attempt_at = Some(Instant::now());
                let prof = st.config.general.profile.clone();
                st.push_log(format!("torjet: starting tor (profile: {prof})..."));
                for w in torrc::check_config_warnings(&st.config) {
                    st.push_log(format!("torjet: WARNING — {w}"));
                }
                st.config.clone()
            };

            let torrc_path = match torrc::write_runtime_torrc(&cfg) {
                Ok(p) => p,
                Err(e) => {
                    let mut st = core.state.lock().unwrap();
                    st.tor_state = TorState::Stopped;
                    st.tor_boot_attempt_at = None;
                    st.push_log(format!("torjet: failed to write torrc: {e:#}"));
                    return;
                }
            };

            let (log_tx, log_rx) = channel::<String>();
            match process::spawn_with_torrc(log_tx, &torrc_path) {
                Ok(proc) => {
                    {
                        let mut st = core.state.lock().unwrap();
                        st.tor_proc = Some(proc);
                    }
                    let log_core = core.clone();
                    thread::spawn(move || {
                        while let Ok(line) = log_rx.recv() {
                            let should_enable_tunnel = {
                                let mut st = log_core.state.lock().unwrap();
                                let just_booted = st.push_log(line);
                                just_booted && st.want_tunnel_after_tor && !st.tunnel_active
                            };
                            if should_enable_tunnel {
                                log_core.enable_tunnel_async();
                            }
                        }
                    });
                }
                Err(e) => {
                    let mut st = core.state.lock().unwrap();
                    st.tor_state = TorState::Stopped;
                    st.bootstrap_pct = 0;
                    st.bootstrap_msg.clear();
                    st.tor_boot_attempt_at = None;
                    st.want_tunnel_after_tor = false;
                    st.push_log(format!("torjet: failed to start tor: {e:#}"));
                }
            }
        });
    }

    pub fn stop_tor_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            let _guard = core.op_lock.lock().unwrap();
            let mut proc_opt = {
                let mut st = core.state.lock().unwrap();
                st.want_tunnel_after_tor = false;
                st.tor_proc.take()
            };
            if let Some(ref mut proc) = proc_opt {
                proc.kill();
            } else {
                process::kill_torjet_tor_processes_graceful();
            }
            let mut st = core.state.lock().unwrap();
            st.tor_state = TorState::Stopped;
            st.bootstrap_pct = 0;
            st.bootstrap_msg.clear();
            st.tor_started_at = None;
            st.tor_boot_attempt_at = None;
            st.circuit_route = None;
            st.circuits.clear();
            st.streams.clear();
            st.active_bridge_ip = None;
            st.last_identity_request = None;
            st.rx_bps = 0.0;
            st.tx_bps = 0.0;
            if st.tunnel_active {
                st.tunnel_verified = false;
                st.public_ip = None;
                st.tunnel_state = TunnelState::TorOffline;
                st.verify_epoch = st.verify_epoch.wrapping_add(1);
                st.push_log(
                    "torjet: tor stopped while fail-closed firewall is STILL active (press ctrl+z to restart Tor or ctrl+x to disable tunnel)".into(),
                );
            } else {
                st.push_log("torjet: tor stopped".into());
            }
        });
    }

    pub fn request_tunnel_up(&self) {
        let (tor_state, tunnel_active) = {
            let mut st = self.state.lock().unwrap();
            st.want_tunnel_after_tor = true;
            (st.tor_state, st.tunnel_active)
        };
        if tunnel_active {
            return;
        }
        match tor_state {
            TorState::Running => self.enable_tunnel_async(),
            TorState::Starting => {
                let mut st = self.state.lock().unwrap();
                st.push_log(
                    "torjet: tunnel queued — will activate automatically as soon as Tor reaches 100%".into(),
                );
            }
            TorState::Stopped => {
                {
                    let mut st = self.state.lock().unwrap();
                    st.push_log(
                        "torjet: starting Tor first and queuing transparent tunnel activation...".into(),
                    );
                }
                self.start_tor_async();
            }
        }
    }

    pub fn enable_tunnel_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            let _guard = core.op_lock.lock().unwrap();
            let (cfg, epoch, before_ip) = {
                let mut st = core.state.lock().unwrap();
                if st.tunnel_active {
                    return;
                }
                if st.tor_state != TorState::Running {
                    st.push_log("torjet: cannot enable tunnel yet — Tor isn't bootstrapped".into());
                    return;
                }
                st.want_tunnel_after_tor = false;
                st.tunnel_state = TunnelState::Enabling;
                st.direct_ip_epoch = st.direct_ip_epoch.wrapping_add(1);
                st.verify_epoch = st.verify_epoch.wrapping_add(1);
                (
                    st.config.clone(),
                    st.verify_epoch,
                    st.before_ip.as_ref().map(|b| b.ip.clone()),
                )
            };

            let redirect_mode = cfg.dns.mode.eq_ignore_ascii_case("redirect");
            let mut fwd_opt: Option<DnsForwarder> = None;
            let mut dns_ip: Option<String> = None;
            let mut redirect_loopback_dns = redirect_mode;

            if !redirect_mode {
                match DnsForwarder::start_with_options(
                    &cfg.dns.listen_addr,
                    cfg.dns.cache_ttl_secs,
                    cfg.dns.log_queries,
                ) {
                    Ok(fwd) => {
                        let ip = fwd.bound_ip.clone();
                        if let Err(e) = dns::override_resolv_conf_ip(&ip) {
                            drop(fwd);
                            let mut st = core.state.lock().unwrap();
                            st.tunnel_state = TunnelState::Failed(format!("DNS setup failed: {e}"));
                            st.push_log(format!("torjet: DNS override failed: {e}"));
                            return;
                        }
                        dns_ip = Some(ip);
                        fwd_opt = Some(fwd);
                    }
                    Err(e) => {
                        // Graceful degradation: fall back to kernel NAT redirect to 5353!
                        redirect_loopback_dns = true;
                        let mut st = core.state.lock().unwrap();
                        st.push_log(format!(
                            "torjet: DNS forwarder bind note ({e}) — falling back to kernel NAT DNS redirect to :5353"
                        ));
                    }
                }
            } else {
                let _ = dns::override_resolv_conf_ip("127.0.0.1");
                dns_ip = Some("127.0.0.1".into());
            }

            match network::enable_tunnel(&cfg, redirect_loopback_dns) {
                Ok(backend) => {
                    let ks = network::current_status();
                    if !(ks.tunnel_chain_active && ks.egress_guard_active) {
                        drop(fwd_opt);
                        dns::restore_resolv_conf();
                        network::disconnect();
                        let mut st = core.state.lock().unwrap();
                        st.tunnel_state = TunnelState::Failed("kernel hooks incomplete".into());
                        st.push_log("torjet: kernel protection incomplete; rolled back".into());
                        return;
                    }

                    {
                        let mut st = core.state.lock().unwrap();
                        st.dns_forwarder = fwd_opt;
                        st.dns_active_ip = dns_ip;
                        st.tunnel_active = true;
                        st.tunnel_verified = false;
                        st.app_tunnel_active = false;
                        st.firewall_backend = backend.as_str().to_string();
                        st.tunnel_state = TunnelState::Verifying { attempt: 1, max: 3 };
                        st.push_log(format!(
                            "torjet: tunnel ACTIVE ({}) — TCP -> 9040, DNS -> 5353, IPv6/UDP/FORWARD blocked",
                            backend.as_str()
                        ));
                        if let Some(notice) = dns::sync_system_resolver_notice() {
                            st.push_log(notice);
                        }
                    }

                    // Run real path verification off op_lock so TunnelDown isn't blocked during retries
                    core.spawn_verification(epoch, before_ip);
                }
                Err(e) => {
                    drop(fwd_opt);
                    dns::restore_resolv_conf();
                    network::disconnect();
                    let mut st = core.state.lock().unwrap();
                    st.tunnel_state = TunnelState::Failed(format!("firewall failed: {e}"));
                    st.push_log(format!("torjet: firewall setup failed: {e:#}"));
                }
            }
        });
    }

    fn spawn_verification(&self, epoch: u64, before_ip: Option<String>) {
        let core = self.clone();
        thread::spawn(move || {
            {
                let mut st = core.state.lock().unwrap();
                if st.verify_epoch != epoch || !st.tunnel_active {
                    return;
                }
                st.push_log(
                    "torjet: verifying Tor circuit readiness & transparent exit path...".into(),
                );
            }

            match crate::control::wait_for_circuit_ready(Duration::from_secs(20)) {
                Ok(()) => {
                    let mut st = core.state.lock().unwrap();
                    if st.verify_epoch != epoch || !st.tunnel_active {
                        return;
                    }
                    st.push_log("torjet: Tor circuit ready; running exit verification...".into());
                }
                Err(e) => {
                    let mut st = core.state.lock().unwrap();
                    if st.verify_epoch != epoch || !st.tunnel_active {
                        return;
                    }
                    st.push_log(format!("torjet: note — {e}; running path probes anyway"));
                }
            }

            let log_core = core.clone();
            let result = ipcheck::verify_transparent_tunnel_with_baseline(
                before_ip.as_deref(),
                move |line| {
                    let mut st = log_core.state.lock().unwrap();
                    if st.verify_epoch != epoch {
                        return;
                    }
                    if line.contains("attempt 1/3") {
                        st.tunnel_state = TunnelState::Verifying { attempt: 1, max: 3 };
                    } else if line.contains("attempt 2/3") {
                        st.tunnel_state = TunnelState::Verifying { attempt: 2, max: 3 };
                    } else if line.contains("attempt 3/3") {
                        st.tunnel_state = TunnelState::Verifying { attempt: 3, max: 3 };
                    }
                    st.push_log(line);
                },
            );

            let should_rollback = {
                let mut st = core.state.lock().unwrap();
                if st.verify_epoch != epoch || !st.tunnel_active {
                    return;
                }
                match result {
                    Ok(info) => {
                        st.tunnel_verified = true;
                        st.tunnel_state = TunnelState::ActiveVerified;
                        st.public_ip = Some(info);
                        st.push_log(
                            "torjet: tunnel ACTIVE & VERIFIED — transparent Tor routing confirmed".into(),
                        );
                        false
                    }
                    Err(e) => {
                        st.tunnel_verified = false;
                        st.tunnel_active = false;
                        st.tunnel_state = TunnelState::Failed(e.to_string());
                        st.public_ip = None;
                        st.push_log(format!(
                            "torjet: verification failed — rolling back rules for safety: {e}"
                        ));
                        true
                    }
                }
            };

            if should_rollback {
                core.disable_tunnel_sync(true);
            }
        });
    }

    pub fn disable_tunnel_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            core.disable_tunnel_sync(false);
        });
    }

    pub fn disable_tunnel_sync(&self, preserve_failed_state: bool) {
        let _guard = self.op_lock.lock().unwrap();
        let fwd = {
            let mut st = self.state.lock().unwrap();
            st.want_tunnel_after_tor = false;
            st.tunnel_active = false;
            st.tunnel_verified = false;
            st.app_tunnel_active = false;
            st.verify_epoch = st.verify_epoch.wrapping_add(1);
            st.direct_ip_epoch = st.direct_ip_epoch.wrapping_add(1);
            if !preserve_failed_state || !matches!(st.tunnel_state, TunnelState::Failed(_)) {
                st.tunnel_state = TunnelState::Inactive;
            }
            st.public_ip = None;
            st.dns_active_ip = None;
            st.dns_forwarder.take()
        };
        drop(fwd);
        network::disconnect();
        dns::restore_resolv_conf();
        {
            let mut st = self.state.lock().unwrap();
            if !preserve_failed_state {
                st.push_log("torjet: tunnel disabled — normal networking & DNS restored".into());
            }
        }
        self.spawn_baseline_ip_lookup();
    }

    pub fn lockdown_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            let _guard = core.op_lock.lock().unwrap();
            let (cfg, fwd) = {
                let mut st = core.state.lock().unwrap();
                st.want_tunnel_after_tor = false;
                st.tunnel_active = false;
                st.tunnel_verified = false;
                st.verify_epoch = st.verify_epoch.wrapping_add(1);
                st.dns_active_ip = None;
                (st.config.clone(), st.dns_forwarder.take())
            };
            drop(fwd);
            dns::restore_resolv_conf();
            match network::enable_lockdown(&cfg) {
                Ok(backend) => {
                    let mut st = core.state.lock().unwrap();
                    st.tunnel_state = TunnelState::Lockdown;
                    st.public_ip = None;
                    st.firewall_backend = backend.as_str().to_string();
                    st.push_log(
                        "torjet: LOCKDOWN ACTIVE — all non-Tor egress, LAN DNS, IPv6 & FORWARD dropped".into(),
                    );
                }
                Err(e) => {
                    let mut st = core.state.lock().unwrap();
                    st.push_log(format!("torjet: lockdown failed: {e:#}"));
                }
            }
        });
    }

    pub fn new_identity_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            {
                let st = core.state.lock().unwrap();
                if let Some(ref fwd) = st.dns_forwarder {
                    fwd.clear_cache();
                }
            }
            match crate::control::send_signal_newnym() {
                Ok(()) => {
                    let mut st = core.state.lock().unwrap();
                    st.last_identity_request = Some(Instant::now());
                    st.push_log(
                        "torjet: new identity requested (NEWNYM + DNS cache cleared)".into(),
                    );
                }
                Err(e) => {
                    let mut st = core.state.lock().unwrap();
                    st.push_log(format!("torjet: new identity failed: {e}"));
                }
            }
        });
    }

    pub fn rotate_bridge_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            let rotated = {
                let mut st = core.state.lock().unwrap();
                let next = torrc::rotate_bridges_in_config(&mut st.config);
                if next.is_some() {
                    let _ = st.config.save();
                    st.bridges = initial_bridge_statuses(&st.config);
                }
                next
            };
            match rotated {
                Some(b) => {
                    {
                        let mut st = core.state.lock().unwrap();
                        st.push_log(format!(
                            "torjet: rotated active bridge -> {} ({})",
                            b.address, b.transport
                        ));
                    }
                    core.spawn_bridge_probe();
                    core.restart_tor_preserving_tunnel();
                }
                None => {
                    let mut st = core.state.lock().unwrap();
                    if st.config.tor.bridges.is_empty() {
                        st.push_log(
                            "torjet: no bridges configured — press 'b' to fetch or add bridges".into(),
                        );
                    } else {
                        st.push_log(
                            "torjet: only 1 bridge configured — press 'b' to add more bridges".into(),
                        );
                    }
                }
            }
        });
    }

    fn restart_tor_preserving_tunnel(&self) {
        let was_running = {
            let st = self.state.lock().unwrap();
            matches!(st.tor_state, TorState::Running | TorState::Starting)
        };
        if !was_running {
            return;
        }
        {
            let _guard = self.op_lock.lock().unwrap();
            let mut proc_opt = {
                let mut st = self.state.lock().unwrap();
                if st.tunnel_active {
                    st.want_tunnel_after_tor = true;
                    st.tunnel_verified = false;
                }
                st.tor_proc.take()
            };
            if let Some(ref mut proc) = proc_opt {
                proc.kill();
            } else {
                process::kill_torjet_tor_processes_graceful();
            }
            let mut st = self.state.lock().unwrap();
            st.tor_state = TorState::Stopped;
            st.bootstrap_pct = 0;
            st.tor_started_at = None;
            st.tor_boot_attempt_at = None;
            st.circuit_route = None;
            st.circuits.clear();
            st.streams.clear();
            st.active_bridge_ip = None;
        }
        self.start_tor_async();
    }

    pub fn run_audit_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            let before = {
                let mut st = core.state.lock().unwrap();
                if st.audit_running {
                    return;
                }
                st.audit_running = true;
                st.before_ip.as_ref().map(|b| b.ip.clone())
            };
            let results = health::run(before.as_deref());
            let mut st = core.state.lock().unwrap();
            st.audit_running = false;
            st.audit_results = results;
        });
    }

    pub fn check_ip_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            let tunnel_active = {
                let mut st = core.state.lock().unwrap();
                if st.ip_checking {
                    return;
                }
                st.ip_checking = true;
                st.tunnel_active
            };
            let res = if tunnel_active {
                ipcheck::lookup_via_transparent_tunnel()
            } else {
                ipcheck::lookup_direct()
            };
            let mut st = core.state.lock().unwrap();
            st.ip_checking = false;
            if let Ok(info) = res {
                if !st.tunnel_active && st.before_ip.is_none() {
                    st.before_ip = Some(info.clone());
                }
                st.public_ip = Some(info);
            }
        });
    }

    pub fn fetch_moat_async(&self) {
        let core = self.clone();
        thread::spawn(move || {
            let proxy = {
                let mut st = core.state.lock().unwrap();
                if st.moat_loading {
                    return;
                }
                st.moat_loading = true;
                st.moat_error = None;
                st.config.tor.upstream_proxy.clone()
            };
            let res = torrc::fetch_moat_defaults_with_proxy(if proxy.trim().is_empty() {
                None
            } else {
                Some(proxy.as_str())
            });
            let mut st = core.state.lock().unwrap();
            st.moat_loading = false;
            match res {
                Ok(mut items) => {
                    // Put bridges the user doesn't already have at the top (`[NEW]` first).
                    let cfg_snap = st.config.clone();
                    items.sort_by_key(|b| torrc::is_bridge_in_config(&cfg_snap, &b.raw));
                    let len = items.len();
                    st.moat_items = items;
                    st.moat_latencies = vec![None; len];
                    st.moat_epoch = st.moat_epoch.wrapping_add(1);
                    st.moat_error = None;
                }
                Err(e) => {
                    st.moat_error = Some(format!("{e:#}"));
                }
            }
        });
    }

    pub fn test_moat_bridges_async(&self) {
        let items = {
            let mut st = self.state.lock().unwrap();
            if st.moat_testing || st.moat_items.is_empty() {
                return;
            }
            st.moat_testing = true;
            st.moat_items.clone()
        };
        let core = self.clone();
        thread::spawn(move || {
            let tested: Vec<Option<Result<u64, String>>> = thread::scope(|s| {
                let handles: Vec<_> = items
                    .iter()
                    .map(|b| {
                        s.spawn(move || {
                            let target = b.probe_target();
                            Some(
                                crate::cli_cmds::probe_bridge_reachability(
                                    &target,
                                    Duration::from_millis(2500),
                                )
                                .map(|ms| ms as u64),
                            )
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let mut st = core.state.lock().unwrap();
            st.moat_testing = false;
            st.moat_latencies = tested;
        });
    }

    fn spawn_control_and_watchdog_loop(&self) {
        let core = self.clone();
        thread::spawn(move || {
            let mut client: Option<ControlClient> = None;
            let mut last_sample: Option<(u64, u64, Instant)> = None;
            let mut last_circuit_poll = Instant::now() - Duration::from_secs(10);
            let mut last_resolv_check = Instant::now();
            let mut last_bridge_probe = Instant::now();
            let mut relay_geo_cache: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();

            while !core.shutdown.load(Ordering::Relaxed) {
                // 1. Check Tor process exit & auto-failover watchdog
                let (tor_state, tunnel_active, dns_ip, should_failover, should_probe_bridges) = {
                    let mut st = core.state.lock().unwrap();
                    if let Some(proc) = st.tor_proc.as_mut() {
                        if let Some(status) = proc.try_wait() {
                            st.push_log(format!("torjet: tor exited ({status})"));
                            st.tor_proc = None;
                            st.tor_state = TorState::Stopped;
                            st.bootstrap_pct = 0;
                            st.bootstrap_msg.clear();
                            st.tor_started_at = None;
                            st.tor_boot_attempt_at = None;
                            st.circuit_route = None;
                            st.circuits.clear();
                            st.streams.clear();
                            st.active_bridge_ip = None;
                            if st.tunnel_active {
                                st.tunnel_verified = false;
                                st.public_ip = None;
                                st.tunnel_state = TunnelState::TorOffline;
                                st.verify_epoch = st.verify_epoch.wrapping_add(1);
                                st.push_log("torjet: tor exited while fail-closed firewall is STILL active".into());
                            }
                        }
                    }

                    if st.tor_state != TorState::Running {
                        st.push_speed_sample(0.0, 0.0);
                        st.rx_bps = 0.0;
                        st.tx_bps = 0.0;
                        st.circuit_route = None;
                        st.circuits.clear();
                        st.streams.clear();
                        last_sample = None;
                        client = None;
                    }

                    let stalled = st.tor_state == TorState::Starting
                        && st.config.general.auto_failover_bridges
                        && st.config.tor.use_bridges
                        && st.config.tor.bridges.len() >= 2
                        && st
                            .tor_boot_attempt_at
                            .is_some_and(|t| t.elapsed() >= Duration::from_secs(st.config.general.bootstrap_stall_secs));

                    // Only probe bridges in background when tunnel is INACTIVE (avoid leaking clearnet probes while connected)
                    let probe = !st.tunnel_active
                        && !st.config.tor.bridges.is_empty()
                        && last_bridge_probe.elapsed() >= Duration::from_secs(45);

                    (
                        st.tor_state,
                        st.tunnel_active,
                        st.dns_active_ip.clone(),
                        stalled,
                        probe,
                    )
                };

                if should_failover {
                    {
                        let mut st = core.state.lock().unwrap();
                        st.tor_boot_attempt_at = Some(Instant::now());
                        let secs = st.config.general.bootstrap_stall_secs;
                        st.push_log(format!(
                            "torjet: bridge bootstrap stalled >= {secs}s — auto-rotating to next bridge"
                        ));
                    }
                    core.rotate_bridge_async();
                }

                if should_probe_bridges {
                    last_bridge_probe = Instant::now();
                    core.spawn_bridge_probe();
                }

                // 2. /etc/resolv.conf integrity guard while tunnel is active
                if tunnel_active && last_resolv_check.elapsed() >= Duration::from_secs(2) {
                    last_resolv_check = Instant::now();
                    if let Some(ref ip) = dns_ip {
                        if dns::ensure_resolv_integrity(ip) {
                            let mut st = core.state.lock().unwrap();
                            st.push_log(
                                "torjet: repaired /etc/resolv.conf after external network manager change".into(),
                            );
                        }
                    }
                }

                // 3. ControlPort traffic + circuits + streams polling when Tor is running
                if tor_state == TorState::Running {
                    if client.is_none() {
                        client = ControlClient::connect().ok();
                    }
                    if let Some(c) = client.as_mut() {
                        match c.get_traffic() {
                            Ok((read, written)) => {
                                let now = Instant::now();
                                let mut st = core.state.lock().unwrap();
                                st.total_down_bytes = read;
                                st.total_up_bytes = written;
                                if let Some((pr, pw, pt)) = last_sample {
                                    let dt = pt.elapsed().as_secs_f64().max(0.001);
                                    let rx_bps = read.saturating_sub(pr) as f64 / dt;
                                    let tx_bps = written.saturating_sub(pw) as f64 / dt;
                                    st.rx_bps = rx_bps;
                                    st.tx_bps = tx_bps;
                                    st.push_speed_sample(rx_bps / 1024.0, tx_bps / 1024.0);
                                }
                                last_sample = Some((read, written, now));
                            }
                            Err(_) => {
                                client = None;
                            }
                        }

                        if last_circuit_poll.elapsed() >= Duration::from_secs(2) {
                            last_circuit_poll = Instant::now();
                            if let Some(c) = client.as_mut() {
                                let mut circuits = c.get_circuits().unwrap_or_default();
                                c.enrich_circuits(&mut circuits, &mut relay_geo_cache);
                                let streams = c.get_streams().unwrap_or_default();
                                let route = circuits
                                    .iter()
                                    .find(|ci| ci.status == "BUILT" && ci.purpose == "GENERAL")
                                    .or_else(|| circuits.iter().find(|ci| ci.status == "BUILT"))
                                    .map(|ci| ci.route.clone());
                                let mut st = core.state.lock().unwrap();
                                st.circuit_route = route;
                                st.circuits = circuits;
                                st.streams = streams;
                            }
                        }
                    }
                }

                thread::sleep(Duration::from_secs(1));
            }
        });
    }

    fn spawn_ipc_server(&self) -> Result<()> {
        fs::create_dir_all(RUN_DIR).ok();
        let sock_path = Path::new(IPC_SOCKET_PATH);
        if sock_path.exists() {
            let _ = fs::remove_file(sock_path);
        }
        let listener = UnixListener::bind(sock_path)
            .with_context(|| format!("binding IPC socket {IPC_SOCKET_PATH}"))?;
        let _ = listener.set_nonblocking(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some(gid) = process::ipc_group_id() {
                if let Ok(c_sock) = std::ffi::CString::new(IPC_SOCKET_PATH) {
                    unsafe { libc::chown(c_sock.as_ptr(), 0, gid as libc::gid_t) };
                }
            }
            let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o660));
        }

        let core = self.clone();
        thread::spawn(move || {
            #[cfg(unix)]
            let listener_fd = {
                use std::os::fd::AsRawFd;
                listener.as_raw_fd()
            };
            while !core.shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let c = core.clone();
                        thread::spawn(move || c.handle_ipc_client(stream));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        #[cfg(unix)]
                        {
                            let mut pfd = libc::pollfd {
                                fd: listener_fd,
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            let _ = unsafe { libc::poll(&mut pfd, 1, 250) };
                        }
                        #[cfg(not(unix))]
                        thread::sleep(Duration::from_millis(250));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        });
        Ok(())
    }

    fn handle_ipc_client(&self, stream: UnixStream) {
        let uid = peer_uid(&stream).unwrap_or(u32::MAX);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let Ok(mut writer) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let resp = match serde_json::from_str::<IpcRequest>(line.trim()) {
            Ok(req) => self.dispatch_ipc(req, uid),
            Err(e) => IpcResponse::Error(format!("invalid IPC request: {e}")),
        };
        if let Ok(json) = serde_json::to_string(&resp) {
            let _ = writer.write_all(json.as_bytes());
            let _ = writer.write_all(b"\n");
            let _ = writer.flush();
        }
    }

    pub(crate) fn dispatch_ipc(&self, req: IpcRequest, client_uid: u32) -> IpcResponse {
        match req {
            IpcRequest::Ping => IpcResponse::Ok {
                message: "pong".into(),
            },
            IpcRequest::GetState => IpcResponse::State(Box::new(self.snapshot())),
            IpcRequest::GetConfig => {
                let cfg = self.state.lock().unwrap().config.clone();
                IpcResponse::Config(Box::new(cfg))
            }
            IpcRequest::UpdateConfig {
                mut config,
                restart_tor,
            } => {
                config.normalize();
                if let Err(e) = config.save() {
                    return IpcResponse::Error(format!("failed to save config: {e:#}"));
                }
                {
                    let mut st = self.state.lock().unwrap();
                    st.config = (*config).clone();
                    st.bridges = initial_bridge_statuses(&st.config);
                    st.firewall_backend =
                        FirewallBackend::resolve(&config.general.firewall_backend)
                            .as_str()
                            .to_string();
                    st.push_log("torjet: configuration saved to /etc/torjet/config.toml".into());
                }
                self.spawn_bridge_probe();
                if restart_tor {
                    let core = self.clone();
                    thread::spawn(move || core.restart_tor_preserving_tunnel());
                }
                IpcResponse::Ok {
                    message: "config updated".into(),
                }
            }
            IpcRequest::StartTor => {
                self.start_tor_async();
                IpcResponse::Ok {
                    message: "starting tor".into(),
                }
            }
            IpcRequest::StopTor => {
                self.stop_tor_async();
                IpcResponse::Ok {
                    message: "stopping tor".into(),
                }
            }
            IpcRequest::TunnelUp => {
                self.request_tunnel_up();
                IpcResponse::Ok {
                    message: "tunnel activation queued".into(),
                }
            }
            IpcRequest::TunnelDown => {
                let global_up = self.state.lock().unwrap().tunnel_active;
                if global_up || matches!(self.state.lock().unwrap().tunnel_state, TunnelState::Lockdown | TunnelState::TorOffline) {
                    self.disable_tunnel_async();
                } else {
                    network::disable_app_tunnel();
                    self.state.lock().unwrap().app_tunnel_active = false;
                }
                IpcResponse::Ok {
                    message: "disabling tunnel".into(),
                }
            }
            IpcRequest::Lockdown => {
                self.lockdown_async();
                IpcResponse::Ok {
                    message: "enabling lockdown".into(),
                }
            }
            IpcRequest::NewIdentity => {
                self.new_identity_async();
                IpcResponse::Ok {
                    message: "NEWNYM requested".into(),
                }
            }
            IpcRequest::RotateBridge => {
                self.rotate_bridge_async();
                IpcResponse::Ok {
                    message: "rotating bridge".into(),
                }
            }
            IpcRequest::CloseCircuit { id } => match crate::control::close_circuit_by_id(&id) {
                Ok(()) => {
                    self.state
                        .lock()
                        .unwrap()
                        .push_log(format!("torjet: closed Tor circuit #{id}"));
                    IpcResponse::Ok {
                        message: format!("closed circuit #{id}"),
                    }
                }
                Err(e) => IpcResponse::Error(format!("{e:#}")),
            },
            IpcRequest::SetProfile { profile } => {
                let res = {
                    let mut st = self.state.lock().unwrap();
                    let r = st.config.apply_profile(&profile);
                    if r.is_ok() {
                        let _ = st.config.save();
                        st.push_log(format!("torjet: switched profile -> {profile}"));
                    }
                    r
                };
                match res {
                    Ok(()) => {
                        let core = self.clone();
                        thread::spawn(move || core.restart_tor_preserving_tunnel());
                        IpcResponse::Ok {
                            message: format!("profile set to {profile}"),
                        }
                    }
                    Err(e) => IpcResponse::Error(format!("{e:#}")),
                }
            }
            IpcRequest::SetExitNodes { countries, strict } => {
                {
                    let mut st = self.state.lock().unwrap();
                    st.config.tor.exit_nodes = crate::config::normalize_country_list(&countries);
                    st.config.tor.strict_nodes = strict;
                    if let Err(e) = st.config.save() {
                        return IpcResponse::Error(format!("saving config: {e:#}"));
                    }
                    let label = if st.config.tor.exit_nodes.is_empty() {
                        "automatic".to_string()
                    } else {
                        st.config.tor.exit_nodes.join(",")
                    };
                    st.push_log(format!(
                        "torjet: exit nodes set to {label} (strict={strict})"
                    ));
                }
                let core = self.clone();
                thread::spawn(move || core.restart_tor_preserving_tunnel());
                IpcResponse::Ok {
                    message: "exit nodes updated".into(),
                }
            }
            IpcRequest::AddBridge { raw } => {
                let norm = crate::config::normalize_bridge_raw(&raw);
                if torrc::parse_bridge_line(&norm).is_none() {
                    return IpcResponse::Error(
                        "invalid bridge line (expected e.g. `Bridge obfs4 IP:PORT ...`)".into(),
                    );
                }
                {
                    let mut st = self.state.lock().unwrap();
                    st.config.tor.bridges.push(crate::config::BridgeEntry {
                        raw: norm.clone(),
                        enabled: true,
                        label: "custom".into(),
                    });
                    st.config.tor.use_bridges = true;
                    st.config.normalize();
                    if let Err(e) = st.config.save() {
                        return IpcResponse::Error(format!("saving config: {e:#}"));
                    }
                    st.bridges = initial_bridge_statuses(&st.config);
                    st.push_log(format!("torjet: added custom bridge: {norm}"));
                }
                self.spawn_bridge_probe();
                IpcResponse::Ok {
                    message: "bridge added".into(),
                }
            }
            IpcRequest::GetTorrc => {
                let cfg = self.state.lock().unwrap().config.clone();
                let custom = torrc::read_custom_torrc();
                let warnings = torrc::check_custom_torrc_conflicts(&custom);
                let rendered = torrc::render_torrc(
                    &cfg,
                    if custom.trim().is_empty() {
                        None
                    } else {
                        Some(custom.as_str())
                    },
                );
                IpcResponse::Torrc(Box::new(crate::ipc::TorrcInfo {
                    custom,
                    rendered,
                    can_edit: client_uid == 0,
                    warnings,
                }))
            }
            IpcRequest::SaveCustomTorrc {
                content,
                force,
                restart_tor,
            } => {
                if client_uid != 0 {
                    return IpcResponse::Error(
                        "root privileges required to edit torrc.custom (use `sudo torjet` or `sudo torjet torrc edit`)"
                            .into(),
                    );
                }
                let cfg = self.state.lock().unwrap().config.clone();
                match torrc::validate_and_save_custom_torrc(&cfg, &content, force) {
                    Ok(warnings) => {
                        {
                            let mut st = self.state.lock().unwrap();
                            st.push_log(
                                "torjet: updated /etc/torjet/torrc.custom (advanced overrides)"
                                    .into(),
                            );
                            for w in &warnings {
                                st.push_log(format!("torjet: [warn] torrc.custom: {w}"));
                            }
                        }
                        if restart_tor {
                            let core = self.clone();
                            thread::spawn(move || core.restart_tor_preserving_tunnel());
                        }
                        let msg = if warnings.is_empty() {
                            "saved & verified torrc.custom".into()
                        } else {
                            format!("saved torrc.custom with {} warning(s)", warnings.len())
                        };
                        IpcResponse::Ok { message: msg }
                    }
                    Err(e) => IpcResponse::Error(format!("{e:#}")),
                }
            }
            IpcRequest::RunAudit => {
                self.run_audit_async();
                IpcResponse::Ok {
                    message: "audit started".into(),
                }
            }
            IpcRequest::CheckIp => {
                self.check_ip_async();
                IpcResponse::Ok {
                    message: "ip check started".into(),
                }
            }
            IpcRequest::FetchMoat => {
                self.fetch_moat_async();
                IpcResponse::Ok {
                    message: "fetching moat bridges".into(),
                }
            }
            IpcRequest::TestMoatBridges => {
                self.test_moat_bridges_async();
                IpcResponse::Ok {
                    message: "testing moat bridges".into(),
                }
            }
            IpcRequest::TestConfiguredBridges => {
                self.spawn_bridge_probe();
                IpcResponse::Ok {
                    message: "testing configured bridges".into(),
                }
            }
            IpcRequest::RegisterAppCgroup { pid, mode } => {
                if let Err(e) = process::verify_pid_owner(pid, client_uid) {
                    return IpcResponse::Error(format!("{e:#}"));
                }
                let dir = match mode {
                    AppCgroupMode::Tunnel => CGROUP_TUNNEL_DIR,
                    AppCgroupMode::Bypass => CGROUP_BYPASS_DIR,
                };
                if let Err(e) = process::move_pid_to_cgroup(pid, dir) {
                    return IpcResponse::Error(format!("{e:#}"));
                }
                if mode == AppCgroupMode::Tunnel {
                    let (cfg, global_up, tor_state) = {
                        let st = self.state.lock().unwrap();
                        (st.config.clone(), st.tunnel_active, st.tor_state)
                    };
                    if !global_up {
                        if let Err(e) = network::enable_app_tunnel(&cfg) {
                            return IpcResponse::Error(format!("enabling app tunnel: {e:#}"));
                        }
                        self.state.lock().unwrap().app_tunnel_active = true;
                    }
                    if tor_state == TorState::Stopped {
                        self.start_tor_async();
                    }
                }
                IpcResponse::Ok {
                    message: format!("pid {pid} attached to {mode:?}"),
                }
            }
            IpcRequest::Shutdown => {
                if client_uid != 0 && !self.state.lock().unwrap().is_daemon {
                    return IpcResponse::Error("only root or daemon mode accepts Shutdown".into());
                }
                self.shutdown.store(true, Ordering::SeqCst);
                DAEMON_SIGNAL_STOP.store(true, Ordering::SeqCst);
                IpcResponse::Ok {
                    message: "shutting down".into(),
                }
            }
        }
    }

    pub fn cleanup(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let (mut proc_opt, fwd_opt) = {
            let mut st = self.state.lock().unwrap();
            st.want_tunnel_after_tor = false;
            st.tunnel_active = false;
            st.tunnel_verified = false;
            (st.tor_proc.take(), st.dns_forwarder.take())
        };
        if let Some(ref mut proc) = proc_opt {
            proc.kill();
        }
        process::kill_torjet_tor_processes_graceful();
        drop(fwd_opt);
        dns::restore_resolv_conf();
        network::disconnect();
        let _ = fs::remove_file(IPC_SOCKET_PATH);
        let _ = fs::remove_file(DAEMON_PID_PATH);
    }
}

/// Runs `torjet daemon` headlessly until SIGINT/SIGTERM/Shutdown.
pub fn run_headless_daemon(auto_up: bool) -> Result<()> {
    unsafe {
        libc::signal(libc::SIGINT, daemon_sig_handler as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, daemon_sig_handler as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, daemon_sig_handler as *const () as libc::sighandler_t);
    }
    DAEMON_SIGNAL_STOP.store(false, Ordering::SeqCst);

    let core = DaemonCore::boot(true)?;
    let _ = fs::write(DAEMON_PID_PATH, format!("{}\n", std::process::id()));

    if auto_up {
        core.request_tunnel_up();
    }

    while !DAEMON_SIGNAL_STOP.load(Ordering::Relaxed) && !core.shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(200));
    }

    core.cleanup();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_daemon_state_bootstrap_transition() {
        let mut st = DaemonState::new(TorjetConfig::default(), true);
        assert_eq!(st.tor_state, TorState::Stopped);
        assert!(!st.push_log("Bootstrapped 50% (loading_descriptors): Loading".into()));
        assert_eq!(st.tor_state, TorState::Starting);
        assert_eq!(st.bootstrap_pct, 50);
        assert!(st.push_log("Bootstrapped 100% (done): Done".into()));
        assert_eq!(st.tor_state, TorState::Running);
        assert_eq!(st.bootstrap_pct, 100);
    }
}
