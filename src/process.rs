//! Supervises the `tor` process running as `torjet-tor`, prepares secure
//! directory ownership, manages cgroup v2 leaf directories for split tunneling,
//! and streams Tor log lines.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant};

use crate::paths::*;

pub struct TorProcess {
    pub child: Child,
}

pub fn chown_tor_user(path: &str) -> Result<()> {
    let output = Command::new("chown")
        .args(["-R", &format!("{TOR_USER}:{TOR_USER}"), path])
        .output()
        .with_context(|| format!("chown {path}"))?;
    if !output.status.success() {
        bail!(
            "chown failed for {path}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// Ensures `/etc/torjet`, `/var/lib/torjet`, `/var/log/torjet`, and `/run/torjet`
/// exist with least-privilege permissions:
/// - `/etc/torjet`: `root:torjet-tor` (`0750`) so the sandboxed Tor user can never modify config/PT paths.
/// - `/var/lib/torjet` & `/var/log/torjet`: `torjet-tor:torjet-tor` (`0750`).
/// - `/run/torjet`: `root:torjet-tor` (`1775`) sticky bit so Tor writes `control_auth_cookie` without
///   owning root's state/snapshot files, and desktop users can reach `torjet.sock` (which enforces 0660).
pub fn prepare_dirs() -> Result<()> {
    let (_, tor_gid) = tor_user_ids()?;

    fs::create_dir_all(CONFIG_DIR).with_context(|| format!("creating {CONFIG_DIR}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(c_cfg) = std::ffi::CString::new(CONFIG_DIR) {
            if unsafe { libc::chown(c_cfg.as_ptr(), 0, tor_gid as libc::gid_t) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("chown root:{TOR_USER} {CONFIG_DIR}"));
            }
        }
        fs::set_permissions(CONFIG_DIR, fs::Permissions::from_mode(0o750))
            .with_context(|| format!("chmod 0750 {CONFIG_DIR}"))?;
    }

    for dir in [DATA_DIR, LOG_DIR] {
        fs::create_dir_all(dir).with_context(|| format!("creating {dir}"))?;
        chown_tor_user(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o750));
        }
    }

    fs::create_dir_all(RUN_DIR).with_context(|| format!("creating {RUN_DIR}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let c_run = std::ffi::CString::new(RUN_DIR).context("invalid RUN_DIR path")?;
        if unsafe { libc::chown(c_run.as_ptr(), 0, tor_gid as libc::gid_t) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("chown root:{TOR_USER} {RUN_DIR}"));
        }
        fs::set_permissions(RUN_DIR, fs::Permissions::from_mode(0o1775))
            .with_context(|| format!("chmod 1775 {RUN_DIR}"))?;
    }

    let cookie = Path::new(COOKIE_PATH);
    if cookie.exists() {
        let _ = fs::remove_file(cookie);
    }
    Ok(())
}

/// Ensures cgroup v2 leaf directories exist so `nftables` `socket cgroupv2`
/// rules can resolve their inodes cleanly.
pub fn ensure_cgroup_dirs() -> bool {
    if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        return false;
    }
    let ok_tunnel = fs::create_dir_all(CGROUP_TUNNEL_DIR).is_ok();
    let ok_bypass = fs::create_dir_all(CGROUP_BYPASS_DIR).is_ok();
    ok_tunnel && ok_bypass
}

pub fn move_pid_to_cgroup(pid: u32, cgroup_dir: &str) -> Result<()> {
    if !ensure_cgroup_dirs() {
        bail!("cgroup v2 unified hierarchy is unavailable at {CGROUP_ROOT}");
    }
    let procs = Path::new(cgroup_dir).join("cgroup.procs");
    fs::write(&procs, format!("{pid}\n"))
        .with_context(|| format!("assigning pid {pid} to {}", procs.display()))?;
    Ok(())
}

fn read_pid_uid(pid: u32) -> Result<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .with_context(|| format!("reading /proc/{pid}/status"))?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(uid) = rest.split_whitespace().next().and_then(|s| s.parse().ok()) {
                return Ok(uid);
            }
        }
    }
    bail!("could not parse Uid of pid {pid}");
}

/// Verifies via `/proc/<pid>/status` that `pid` is owned by `expected_uid` (or `expected_uid == 0`).
pub fn verify_pid_owner(pid: u32, expected_uid: u32) -> Result<()> {
    if expected_uid == 0 {
        return Ok(());
    }
    let real_uid = read_pid_uid(pid)?;
    if real_uid == expected_uid {
        return Ok(());
    }
    bail!("permission denied: pid {pid} belongs to uid {real_uid}, not {expected_uid}");
}

/// Lists active PIDs inside Torjet's `tunnel` and `bypass` cgroup v2 leaves.
pub fn list_cgroup_apps() -> Vec<crate::ipc::AppCgroupProc> {
    use crate::ipc::{AppCgroupMode, AppCgroupProc};

    let mut out = Vec::new();
    for (dir, mode) in [
        (CGROUP_TUNNEL_DIR, AppCgroupMode::Tunnel),
        (CGROUP_BYPASS_DIR, AppCgroupMode::Bypass),
    ] {
        let Ok(procs) = fs::read_to_string(Path::new(dir).join("cgroup.procs")) else {
            continue;
        };
        for tok in procs.lines() {
            let Ok(pid) = tok.trim().parse::<u32>() else {
                continue;
            };
            let name = fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".into());
            let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
                .map(|bytes| {
                    let s = bytes
                        .split(|&b| b == 0)
                        .filter(|p| !p.is_empty())
                        .map(|p| String::from_utf8_lossy(p).into_owned())
                        .collect::<Vec<_>>()
                        .join(" ");
                    if s.is_empty() {
                        name.clone()
                    } else {
                        s
                    }
                })
                .unwrap_or_else(|_| name.clone());
            let uid = read_pid_uid(pid).unwrap_or(u32::MAX);
            out.push(AppCgroupProc {
                pid,
                mode,
                name,
                cmdline,
                uid,
            });
        }
    }
    out
}

/// Stops any distro system `tor` unit and reaps orphaned `torjet-tor` processes
/// so ports 9050/9040/5353/9051 are clean before starting Tor.
pub fn clear_conflicting_tor() {
    kill_torjet_tor_processes_graceful();

    for unit in ["tor", "tor@default"] {
        let _ = Command::new("systemctl")
            .args(["stop", unit])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    for _ in 0..30 {
        if !listener_port_busy(SOCKS_PORT)
            && !listener_port_busy(TRANS_PORT)
            && !listener_port_busy(DNS_PORT)
            && !listener_port_busy(CONTROL_PORT)
        {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn listener_port_busy(port: u16) -> bool {
    tcp_port_busy(port) || udp_port_busy(port)
}

fn tcp_port_busy(port: u16) -> bool {
    Command::new("ss")
        .args(["-H", "-ltn", &format!("sport = :{port}")])
        .output()
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(false)
}

fn udp_port_busy(port: u16) -> bool {
    Command::new("ss")
        .args(["-H", "-lun", &format!("sport = :{port}")])
        .output()
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(false)
}

pub fn tor_user_ids() -> Result<(u32, u32)> {
    let c_name = std::ffi::CString::new(TOR_USER).context("invalid TOR_USER")?;
    let pwd = unsafe { libc::getpwnam(c_name.as_ptr()) };
    if !pwd.is_null() {
        return unsafe { Ok(((*pwd).pw_uid, (*pwd).pw_gid)) };
    }
    bail!("user `{TOR_USER}` does not exist — run the installer first");
}

pub fn ipc_group_id() -> Option<u32> {
    for name in [IPC_GROUP, TOR_USER] {
        if let Ok(c_name) = std::ffi::CString::new(name) {
            let grp = unsafe { libc::getgrnam(c_name.as_ptr()) };
            if !grp.is_null() {
                return Some(unsafe { (*grp).gr_gid });
            }
        }
    }
    None
}

/// Drops `groups`, `gid`, and `uid` inside `pre_exec` while still root so the
/// child runs with exact least-privilege credentials.
pub fn drop_privileges_cmd(cmd: &mut Command, uid: u32, gid: u32) {
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(move || {
            let g = gid as libc::gid_t;
            let u = uid as libc::uid_t;
            if libc::setgroups(1, &g) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setgid(g) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::setuid(u) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

pub fn spawn_with_torrc(log_tx: Sender<String>, torrc_path: &str) -> Result<TorProcess> {
    prepare_dirs()?;
    clear_conflicting_tor();

    let tor_bin = find_tor_bin();
    if !Path::new(tor_bin).exists() {
        bail!("{tor_bin} not found — was tor installed correctly?");
    }

    crate::torrc::verify_torrc_file(torrc_path)?;

    let tor_args = ["-f", torrc_path, "--Log", "notice stdout"];
    let mut cmd;
    if unsafe { libc::geteuid() } == 0 {
        let (uid, gid) = tor_user_ids()?;
        cmd = Command::new(tor_bin);
        cmd.args(tor_args);
        drop_privileges_cmd(&mut cmd, uid, gid);
    } else {
        cmd = Command::new("sudo");
        cmd.args(["-u", TOR_USER, tor_bin]);
        cmd.args(tor_args);
    }

    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning tor")?;

    let stdout = child.stdout.take().expect("piped stdout");
    let tx = log_tx.clone();
    thread::spawn(move || {
        let reader = BufReader::new(stdout);
        for line in reader.lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    let stderr = child.stderr.take().expect("piped stderr");
    thread::spawn(move || {
        let reader = BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            if log_tx.send(line).is_err() {
                break;
            }
        }
    });

    Ok(TorProcess { child })
}

/// Gracefully asks `torjet-tor` processes to exit via `SIGINT`/`SIGTERM` so Tor
/// persists its guard/consensus state, then escalates to `SIGKILL` after 2s.
pub fn kill_torjet_tor_processes_graceful() {
    let any_alive = Command::new("pgrep")
        .args(["-u", TOR_USER])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !any_alive {
        return;
    }

    let _ = Command::new("pkill")
        .args(["-INT", "-u", TOR_USER])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(2200) {
        let still_alive = Command::new("pgrep")
            .args(["-u", TOR_USER])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !still_alive {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }

    kill_torjet_tor_processes();
}

/// Force-kills every process owned by `torjet-tor`.
pub fn kill_torjet_tor_processes() {
    let _ = Command::new("pkill")
        .args(["-KILL", "-u", TOR_USER])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

impl TorProcess {
    pub fn kill(&mut self) {
        // Send SIGINT to direct child first if running as root so Tor flushes state.
        let pid = self.child.id() as libc::pid_t;
        if pid > 0 {
            unsafe {
                libc::kill(pid, libc::SIGINT);
            }
        }
        kill_torjet_tor_processes_graceful();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    pub fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().ok().flatten()
    }
}

/// Parse a `Bootstrapped NN% (tag): message` line, if present.
pub fn parse_bootstrap(line: &str) -> Option<(u8, String)> {
    let idx = line.find("Bootstrapped ")?;
    let rest = &line[idx + "Bootstrapped ".len()..];
    let pct_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    let pct: u8 = pct_str.parse().ok()?;
    let mut after_pct = rest[pct_str.len()..].trim_start_matches('%').trim();
    if after_pct.starts_with('(') {
        if let Some(close) = after_pct.find(')') {
            after_pct = after_pct[close + 1..].trim_start();
        }
    }
    let message = after_pct.trim_start_matches(':').trim().to_string();
    Some((pct, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bootstrap_standard() {
        let line = "Oct 04 01:00:00.000 [notice] Bootstrapped 10% (conn_done): Connected to a relay";
        let (pct, msg) = parse_bootstrap(line).expect("parsed");
        assert_eq!(pct, 10);
        assert_eq!(msg, "Connected to a relay");
    }

    #[test]
    fn test_parse_bootstrap_100() {
        let line = "Bootstrapped 100% (done): Done";
        let (pct, msg) = parse_bootstrap(line).expect("parsed");
        assert_eq!(pct, 100);
        assert_eq!(msg, "Done");
    }

    #[test]
    fn test_parse_bootstrap_without_parentheses() {
        let line = "Bootstrapped 5%: Connecting to directory server";
        let (pct, msg) = parse_bootstrap(line).expect("parsed");
        assert_eq!(pct, 5);
        assert_eq!(msg, "Connecting to directory server");
    }

    #[test]
    fn test_parse_bootstrap_none() {
        assert_eq!(parse_bootstrap("Tor 0.4.8.10 opening log file"), None);
    }
}
