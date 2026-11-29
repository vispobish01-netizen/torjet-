//! Line-delimited JSON IPC protocol over `/run/torjet/torjet.sock` with
//! `SO_PEERCRED` peer authentication.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use crate::config::TorjetConfig;
use crate::control::{CircuitInfo, StreamInfo};
use crate::dns::DnsQueryEntry;
use crate::health::Check;
use crate::ipcheck::IpInfo;
use crate::paths::IPC_SOCKET_PATH;
use crate::torrc::FetchedBridge;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TorState {
    #[default]
    Stopped,
    Starting,
    Running,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum TunnelState {
    #[default]
    Inactive,
    Enabling,
    TorOffline,
    Verifying { attempt: usize, max: usize },
    ActiveVerified,
    Lockdown,
    Failed(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeStatus {
    pub line: String,
    pub transport: String,
    pub enabled: bool,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppCgroupMode {
    Tunnel,
    Bypass,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppCgroupProc {
    pub pid: u32,
    pub mode: AppCgroupMode,
    pub name: String,
    pub cmdline: String,
    pub uid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    Ping,
    GetState,
    GetConfig,
    UpdateConfig { config: Box<TorjetConfig>, restart_tor: bool },
    StartTor,
    StopTor,
    TunnelUp,
    TunnelDown,
    Lockdown,
    NewIdentity,
    RotateBridge,
    CloseCircuit { id: String },
    SetProfile { profile: String },
    SetExitNodes { countries: Vec<String>, strict: bool },
    AddBridge { raw: String },
    GetTorrc,
    SaveCustomTorrc { content: String, force: bool, restart_tor: bool },
    RunAudit,
    CheckIp,
    FetchMoat,
    TestMoatBridges,
    TestConfiguredBridges,
    RegisterAppCgroup { pid: u32, mode: AppCgroupMode },
    Shutdown,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TorrcInfo {
    pub custom: String,
    pub rendered: String,
    pub can_edit: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Ok { message: String },
    State(Box<DaemonSnapshot>),
    Config(Box<TorjetConfig>),
    Torrc(Box<TorrcInfo>),
    Error(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DaemonSnapshot {
    pub tor_state: TorState,
    pub tunnel_state: TunnelState,
    pub tunnel_active: bool,
    pub tunnel_verified: bool,
    pub app_tunnel_active: bool,
    pub bootstrap_pct: u8,
    pub bootstrap_msg: String,
    pub uptime_secs: Option<u64>,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub down_history: Vec<f64>,
    pub up_history: Vec<f64>,
    pub total_down_bytes: u64,
    pub total_up_bytes: u64,
    pub before_ip: Option<IpInfo>,
    pub public_ip: Option<IpInfo>,
    pub circuit_route: Option<String>,
    pub circuits: Vec<CircuitInfo>,
    pub streams: Vec<StreamInfo>,
    pub dns_queries: Vec<DnsQueryEntry>,
    pub bridges: Vec<BridgeStatus>,
    pub audit_running: bool,
    pub audit_results: Vec<Check>,
    pub ip_checking: bool,
    pub moat_loading: bool,
    pub moat_items: Vec<FetchedBridge>,
    pub moat_error: Option<String>,
    pub moat_testing: bool,
    pub moat_latencies: Vec<Option<Result<u64, String>>>,
    #[serde(default)]
    pub moat_epoch: u64,
    pub logs: Vec<String>,
    pub last_identity_age_secs: Option<u64>,
    pub active_profile: String,
    pub firewall_backend: String,
    pub dns_active_ip: Option<String>,
    pub onion_hostnames: Vec<(String, String)>,
    #[serde(default)]
    pub app_procs: Vec<AppCgroupProc>,
    pub is_daemon: bool,
}

pub fn send_request(req: &IpcRequest) -> Result<IpcResponse> {
    let mut stream = UnixStream::connect(IPC_SOCKET_PATH)
        .with_context(|| format!("connecting to torjetd socket at {IPC_SOCKET_PATH}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let json = serde_json::to_string(req)?;
    stream.write_all(json.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        bail!("torjetd closed IPC connection without response");
    }
    let resp: IpcResponse =
        serde_json::from_str(line.trim()).context("decoding torjetd IPC response")?;
    Ok(resp)
}

pub fn daemon_alive() -> bool {
    matches!(send_request(&IpcRequest::Ping), Ok(IpcResponse::Ok { .. }))
}

pub fn get_state() -> Result<DaemonSnapshot> {
    match send_request(&IpcRequest::GetState)? {
        IpcResponse::State(s) => Ok(*s),
        IpcResponse::Error(e) => bail!("{e}"),
        _ => bail!("unexpected IPC response"),
    }
}

pub fn get_config() -> Result<TorjetConfig> {
    match send_request(&IpcRequest::GetConfig)? {
        IpcResponse::Config(c) => Ok(*c),
        IpcResponse::Error(e) => bail!("{e}"),
        _ => bail!("unexpected IPC response"),
    }
}

#[cfg(unix)]
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Some(cred.uid)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipc_roundtrip_serialization() {
        let req = IpcRequest::RegisterAppCgroup {
            pid: 12345,
            mode: AppCgroupMode::Tunnel,
        };
        let encoded = serde_json::to_string(&req).unwrap();
        let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
        assert!(matches!(
            decoded,
            IpcRequest::RegisterAppCgroup {
                pid: 12345,
                mode: AppCgroupMode::Tunnel
            }
        ));

        let snap = DaemonSnapshot::default();
        let s_json = serde_json::to_string(&IpcResponse::State(Box::new(snap))).unwrap();
        let s_dec: IpcResponse = serde_json::from_str(&s_json).unwrap();
        assert!(matches!(s_dec, IpcResponse::State(_)));

        let tr = IpcRequest::SaveCustomTorrc {
            content: "NumEntryGuards 2\n".into(),
            force: false,
            restart_tor: true,
        };
        let t_dec: IpcRequest = serde_json::from_str(&serde_json::to_string(&tr).unwrap()).unwrap();
        assert!(matches!(t_dec, IpcRequest::SaveCustomTorrc { .. }));
    }
}
