//! Spawns and supervises the actual `tor` binary, running as the
//! unprivileged `torjet-tor` user, and streams its log output into the
//! shared app state for the TUI / bootstrap-progress parsing.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;

use crate::paths::*;

pub struct TorProcess {
    pub child: Child,
}

/// Make sure the directories tor needs exist and are owned by the tor
/// user. This has to happen on every start, not just install, since e.g.
/// /run is often a tmpfs that's empty again after reboot.
pub fn prepare_dirs() -> Result<()> {
    for dir in [DATA_DIR, RUN_DIR, LOG_DIR] {
        fs::create_dir_all(dir).with_context(|| format!("creating {dir}"))?;
        chown(dir)?;
    }
    Ok(())
}

fn chown(path: &str) -> Result<()> {
    let output = Command::new("chown")
        .args(["-R", &format!("{TOR_USER}:{TOR_USER}"), path])
        .output()
        .with_context(|| format!("chown {path}"))?;
    if !output.status.success() {
        bail!("chown failed for {path}: {}", String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(())
}

/// Stop the distro's system tor unit if present, and free up our ports —
/// otherwise our own tor fails to bind and it's a confusing error.
pub fn clear_conflicting_tor() {
    // Orphans from an earlier torjet session (see TorProcess::kill) would
    // still be holding our ports; they are ours, so reap them first.
    kill_torjet_tor_processes();

    // torjet owns 9050/9040/5353/9051. A distro Tor using those ports
    // must be stopped before we spawn the torjet instance. The old code
    // used `systemctl --no-block`, which races our spawn and produced:
    // "Address already in use" for all four listeners.
    for unit in ["tor", "tor@default"] {
        let _ = Command::new("systemctl")
            .args(["stop", unit])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    // Give systemd/process teardown a short, bounded window. Never sleep
    // indefinitely and never kill an unrelated process.
    for _ in 0..30 {
        if !listener_port_busy(SOCKS_PORT)
            && !listener_port_busy(TRANS_PORT)
            && !listener_port_busy(DNS_PORT)
            && !listener_port_busy(CONTROL_PORT)
        {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Checks BOTH TCP and UDP. This used to be TCP-only (`ss -ltn`), which
/// silently missed DNS_PORT: Tor's DNSPort listens on UDP as well as
/// TCP (dns.rs forwards DNS queries to it over UDP), so a leftover/
/// zombie tor process still holding the UDP side of DNS_PORT (e.g. from
/// a prior crashed session) was invisible to this check. That let
/// clear_conflicting_tor() return early thinking every port was free,
/// spawn() would launch a new tor, and its DNSPort UDP bind would fail
/// or collide with no obvious error surfaced anywhere — the tunnel
/// looked "active" while DNS quietly never worked.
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
    let out_u = Command::new("id").args(["-u", TOR_USER]).output().context("looking up tor user uid")?;
    if !out_u.status.success() {
        bail!("user `{TOR_USER}` does not exist — run the installer first");
    }
    let uid: u32 = String::from_utf8_lossy(&out_u.stdout).trim().parse().context("parsing tor user uid")?;

    let out_g = Command::new("id").args(["-g", TOR_USER]).output().context("looking up tor user gid")?;
    let gid: u32 = String::from_utf8_lossy(&out_g.stdout).trim().parse().unwrap_or(uid);
    Ok((uid, gid))
}

/// Spawn `tor` as the torjet-tor user directly (or via sudo fallback), with stdout piped so
/// we can read its log lines live. A background thread forwards each
/// line to `tx` as it arrives.
pub fn spawn(log_tx: Sender<String>) -> Result<TorProcess> {
    prepare_dirs()?;
    clear_conflicting_tor();

    let tor_bin = find_tor_bin();
    if !std::path::Path::new(tor_bin).exists() {
        bail!("{tor_bin} not found — was tor installed correctly?");
    }

    let mut cmd;
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::process::CommandExt;
        let (uid, gid) = tor_user_ids()?;
        cmd = Command::new(tor_bin);
        cmd.args(["-f", TORRC_PATH, "--Log", "notice stdout"]);
        cmd.uid(uid);
        cmd.gid(gid);
    } else {
        cmd = Command::new("sudo");
        cmd.args([
            "-u",
            TOR_USER,
            tor_bin,
            "-f",
            TORRC_PATH,
            "--Log",
            "notice stdout",
        ]);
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

/// Kill every process owned by the dedicated `torjet-tor` user (tor itself
/// and its lyrebird transport). That user exists only for this purpose, so
/// this can never hit anything that isn't ours. Best-effort.
pub fn kill_torjet_tor_processes() {
    let _ = Command::new("pkill")
        .args(["-KILL", "-u", TOR_USER])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

impl TorProcess {
    /// BUG FIX: `self.child` is the `sudo` wrapper, not tor. `Child::kill()`
    /// sends SIGKILL, which sudo cannot forward to its command, so killing
    /// sudo left tor running as an orphan (verified: the command is
    /// reparented to init and keeps running). Stopping from the TUI or
    /// quitting therefore left a live tor holding 9050/9040/5353/9051, and
    /// the next start hit "Address already in use" — a plausible source of
    /// the stale-ControlPort / bad-cookie errors seen before. Kill tor via
    /// its dedicated uid first, then reap the wrapper.
    pub fn kill(&mut self) {
        kill_torjet_tor_processes();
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
    // A real line looks like "45% (loading_descriptors): message" — strip
    // the parenthetical tag first, or it ends up prepended to every
    // bootstrap message shown in the UI instead of the actual text.
    if after_pct.starts_with('(') {
        if let Some(close) = after_pct.find(')') {
            after_pct = after_pct[close + 1..].trim_start();
        }
    }
    let message = after_pct.trim_start_matches(':').trim().to_string();
    Some((pct, message))
}

/// Best-effort extraction of "new bridge descriptor" / "Bridge '<nick>'"
/// lines, just for surfacing bridge nicknames in the log without full
/// control-port parsing.
#[allow(dead_code)]
pub fn parse_bridge_nick(line: &str) -> Option<String> {
    if let Some(idx) = line.find("Bridge '") {
        let rest = &line[idx + "Bridge '".len()..];
        let nick: String = rest.chars().take_while(|c| *c != '\'').collect();
        return Some(nick);
    }
    None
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

    #[test]
    fn test_parse_bridge_nick() {
        let line = "Learned new bridge descriptor for Bridge 'my_fast_bridge' at 1.2.3.4:443";
        assert_eq!(parse_bridge_nick(line), Some("my_fast_bridge".into()));
        assert_eq!(parse_bridge_nick("No bridge here"), None);
    }
}