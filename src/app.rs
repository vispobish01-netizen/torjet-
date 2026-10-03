use std::collections::VecDeque;
use std::time::Instant;

use crate::ipcheck::IpInfo;
use crate::torrc::BridgeLine;

pub const MAX_LOG_LINES: usize = 500;
pub const SPARKLINE_LEN: usize = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TorState {
    Stopped,
    Starting,
    Running,
}

#[derive(Debug, Clone, Default)]
pub struct BridgeStatus {
    pub line: String,
    pub transport: String,
    pub ok: bool,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct SecurityLab {
    pub show_popup: bool,
    pub input_mode: bool,
    pub target: String,
    pub running: bool,
    pub results: Vec<crate::security::Finding>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct HealthDashboard {
    pub show_popup: bool,
    pub running: bool,
    pub results: Vec<crate::health::Check>,
}

pub struct App {
    pub tor_state: TorState,
    pub tunnel_active: bool,
    pub profile: String,

    pub bootstrap_pct: u8,
    pub bootstrap_msg: String,

    pub before_ip: Option<IpInfo>,
    pub public_ip: Option<IpInfo>,
    pub tunnel_verified: bool,

    pub bridges: Vec<BridgeLine>,
    pub bridge_status: Vec<BridgeStatus>,

    pub down_kbps_history: VecDeque<f64>,
    pub up_kbps_history: VecDeque<f64>,
    pub total_down_bytes: u64,
    pub total_up_bytes: u64,

    pub logs: VecDeque<String>,
    pub last_identity_request: Option<Instant>,
    pub tor_started_at: Option<Instant>,
    pub circuit_route: Option<String>,
    pub app_start: Instant,

    pub show_ip_popup: bool,
    pub ip_popup_loading: bool,

    pub security: SecurityLab,
    pub health: HealthDashboard,
    pub log_scroll: usize,
}

impl App {
    pub fn new(profile: String) -> Self {
        Self {
            tor_state: TorState::Stopped,
            tunnel_active: false,
            profile,
            bootstrap_pct: 0,
            bootstrap_msg: String::new(),
            before_ip: None,
            public_ip: None,
            tunnel_verified: false,
            bridges: Vec::new(),
            bridge_status: Vec::new(),
            down_kbps_history: VecDeque::with_capacity(SPARKLINE_LEN),
            up_kbps_history: VecDeque::with_capacity(SPARKLINE_LEN),
            total_down_bytes: 0,
            total_up_bytes: 0,
            logs: VecDeque::with_capacity(MAX_LOG_LINES),
            last_identity_request: None,
            tor_started_at: None,
            circuit_route: None,
            app_start: Instant::now(),
            show_ip_popup: false,
            ip_popup_loading: false,
            security: SecurityLab::default(),
            health: HealthDashboard::default(),
            log_scroll: 0,
        }
    }

    pub fn push_log(&mut self, line: String) {
        if let Some((pct, msg)) = crate::process::parse_bootstrap(&line) {
            self.bootstrap_pct = pct;
            self.bootstrap_msg = msg;
            if pct == 100 {
                self.tor_state = TorState::Running;
                if self.tor_started_at.is_none() {
                    self.tor_started_at = Some(std::time::Instant::now());
                }
            } else if pct > 0 {
                self.tor_state = TorState::Starting;
            }
        }
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(line);
    }

    pub fn push_speed_sample(&mut self, down_kbps: f64, up_kbps: f64) {
        if self.down_kbps_history.len() >= SPARKLINE_LEN {
            self.down_kbps_history.pop_front();
        }
        if self.up_kbps_history.len() >= SPARKLINE_LEN {
            self.up_kbps_history.pop_front();
        }
        self.down_kbps_history.push_back(down_kbps);
        self.up_kbps_history.push_back(up_kbps);
    }
}
