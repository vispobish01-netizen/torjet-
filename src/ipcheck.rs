//! Public-IP & transparent path verification with Tor consensus fallback.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use crate::paths::SOCKS_PORT;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpInfo {
    pub ip: String,
    pub label: String,
}

fn curl_exit_reason(code: i32) -> &'static str {
    match code {
        6 => "DNS lookup failed",
        7 => "connection failed",
        28 => "timed out",
        35 => "TLS handshake failed",
        52 => "empty response",
        56 => "connection reset",
        _ => "see curl exit code",
    }
}

fn get_nobody_uid_gid() -> (u32, u32) {
    unsafe {
        let name = std::ffi::CString::new("nobody").unwrap();
        let pwd = libc::getpwnam(name.as_ptr());
        if !pwd.is_null() {
            return ((*pwd).pw_uid, (*pwd).pw_gid);
        }
    }
    (65534, 65534)
}

fn curl_raw(as_nobody: bool, args: &[&str], timeout: Duration) -> Result<String> {
    let timeout_s = format!("{:.2}", timeout.as_secs_f64().max(0.1));
    let mut full: Vec<&str> = vec!["-4", "-fsS", "--max-time", &timeout_s];
    full.extend_from_slice(args);

    let mut cmd = Command::new("curl");
    cmd.args(&full);

    if as_nobody && unsafe { libc::geteuid() } == 0 {
        let (uid, gid) = get_nobody_uid_gid();
        crate::process::drop_privileges_cmd(&mut cmd, uid, gid);
    }

    let output = cmd.output().context("running curl")?;
    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        let err = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("curl exited with {} ({}): {}", code, curl_exit_reason(code), err.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn curl_text(as_nobody: bool, args: &[&str], timeout: Duration) -> Result<String> {
    let text = curl_raw(as_nobody, args, timeout)?;
    if text.is_empty() {
        anyhow::bail!("curl returned no IP");
    }
    let ip: IpAddr = text
        .parse()
        .with_context(|| format!("endpoint returned non-IP text: {text:?}"))?;
    if !ip.is_ipv4() {
        anyhow::bail!("endpoint returned non-IPv4 address: {ip}");
    }
    Ok(ip.to_string())
}

fn try_endpoints(as_nobody: bool, proxy: Option<String>, timeout: Duration) -> Result<IpInfo> {
    let endpoints = [
        "https://api.ipify.org",
        "https://icanhazip.com",
        "https://ifconfig.me/ip",
        "https://checkip.amazonaws.com",
        "https://ipinfo.io/ip",
    ];
    let mut last = None;
    for endpoint in endpoints {
        let mut args: Vec<&str> = Vec::new();
        let proxy_owned = proxy.clone();
        if let Some(ref p) = proxy_owned {
            args.extend(["--socks5-hostname", p.as_str()]);
        }
        args.push(endpoint);
        match curl_text(as_nobody, &args, timeout) {
            Ok(ip) => return Ok(IpInfo { label: ip.clone(), ip }),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no IP endpoints available")))
}

pub fn lookup_direct() -> Result<IpInfo> {
    try_endpoints(false, None, Duration::from_secs(5))
}

pub fn lookup_via_tor() -> Result<IpInfo> {
    try_endpoints(false, Some(format!("127.0.0.1:{SOCKS_PORT}")), Duration::from_secs(8))
}

pub fn lookup_via_transparent_tunnel() -> Result<IpInfo> {
    try_endpoints(true, None, Duration::from_secs(10))
}

pub fn query_tor_check_endpoint(as_nobody: bool, timeout: Duration) -> Result<(String, bool)> {
    let body = curl_raw(as_nobody, &["https://check.torproject.org/api/ip"], timeout)?;
    parse_tor_check_json(&body)
}

pub fn parse_tor_check_json(body: &str) -> Result<(String, bool)> {
    let v: serde_json::Value =
        serde_json::from_str(body).context("parsing check.torproject.org JSON")?;
    let ip = v
        .get("IP")
        .and_then(|x| x.as_str())
        .context("missing IP in response")?
        .to_string();
    let is_tor = v
        .get("IsTor")
        .and_then(|x| x.as_bool())
        .context("missing IsTor in response")?;
    Ok((ip, is_tor))
}

pub fn test_tor_socks_connectivity(timeout: Duration) -> Result<(String, bool)> {
    let proxy = format!("127.0.0.1:{SOCKS_PORT}");
    let body = curl_raw(
        false,
        &["--socks5-hostname", &proxy, "https://check.torproject.org/api/ip"],
        timeout,
    )?;
    parse_tor_check_json(&body)
}

pub fn log_failure_diagnostics(log_fn: &mut dyn FnMut(String)) {
    log_fn("torjet: === PATH FAILURE DIAGNOSTICS ===".into());
    match crate::control::get_circuit_status_raw() {
        Ok(raw) => {
            let lines: Vec<&str> = raw
                .lines()
                .map(str::trim)
                .filter(|l| {
                    !l.is_empty()
                        && *l != "250 OK"
                        && !l.starts_with("250+circuit-status=")
                        && *l != "."
                })
                .collect();
            if lines.is_empty() {
                log_fn("torjet: [diag] Tor circuit-status: no active circuits built".into());
            } else {
                log_fn(format!("torjet: [diag] Tor circuit-status ({} circuit(s)):", lines.len()));
                for l in lines.iter().take(6) {
                    log_fn(format!("torjet: [diag]   {l}"));
                }
            }
        }
        Err(e) => {
            log_fn(format!("torjet: [diag] Tor circuit-status query error: {e}"));
        }
    }

    match test_tor_socks_connectivity(Duration::from_secs(10)) {
        Ok((ip, is_tor)) => {
            log_fn(format!(
                "torjet: [diag] direct SOCKS check: SUCCESS (IP={ip}, IsTor={is_tor}) — Tor works; check firewall/DNS path"
            ));
        }
        Err(e) => {
            log_fn(format!(
                "torjet: [diag] direct SOCKS check: FAILED ({e}) — Tor circuit/bridge issue likely"
            ));
        }
    }

    let ipt_diags = crate::network::get_torjet_trans_diagnostics();
    log_fn("torjet: [diag] firewall rules & counters:".into());
    for d in ipt_diags.iter().take(12) {
        log_fn(format!("torjet: [diag]   {d}"));
    }
}

pub fn verify_transparent_tunnel_custom<F, Q, R, D>(
    mut log_fn: F,
    mut query_fn: Q,
    mut reset_circuit_fn: R,
    mut log_diagnostics_fn: D,
    timeouts: &[Duration],
    retry_delay: Duration,
) -> Result<IpInfo>
where
    F: FnMut(String),
    Q: FnMut(Duration) -> Result<(String, bool)>,
    R: FnMut() -> Result<()>,
    D: FnMut(&mut dyn FnMut(String)),
{
    let mut last_err = String::new();
    let max_attempts = timeouts.len();

    for (i, &timeout) in timeouts.iter().enumerate() {
        let attempt = i + 1;
        log_fn(format!(
            "torjet: verification attempt {attempt}/{max_attempts} (timeout: {}s)...",
            timeout.as_secs()
        ));

        match query_fn(timeout) {
            Ok((ip, true)) => {
                log_fn(format!(
                    "torjet: verification confirmed (attempt {attempt}/{max_attempts}): exit IP={ip}"
                ));
                return Ok(IpInfo {
                    label: format!("{ip} [Tor Exit]"),
                    ip,
                });
            }
            Ok((ip, false)) => {
                let msg = format!(
                    "transparent redirect check returned non-Tor / baseline IP: {ip}"
                );
                log_fn(format!(
                    "torjet: verification attempt {attempt}/{max_attempts} failed: {msg}"
                ));
                last_err = msg;
            }
            Err(e) => {
                let msg = e.to_string();
                log_fn(format!(
                    "torjet: verification attempt {attempt}/{max_attempts} failed: {msg}"
                ));
                last_err = msg;
            }
        }

        if attempt < max_attempts {
            // Only force NEWNYM on attempt 2 -> 3 or if real IP leaked, to respect Tor's 10s rate limit.
            if attempt >= 2 || last_err.contains("non-Tor") {
                log_fn("torjet: requesting new Tor circuit (SIGNAL NEWNYM) before retry...".into());
                if let Err(e) = reset_circuit_fn() {
                    log_fn(format!("torjet: warning — SIGNAL NEWNYM failed: {e}"));
                }
            }
            if !retry_delay.is_zero() {
                std::thread::sleep(retry_delay);
            }
        }
    }

    log_diagnostics_fn(&mut log_fn);
    anyhow::bail!("transparent tunnel verification failed after {max_attempts} attempts: {last_err}")
}

/// Robust verification with consensus exit-IP fallback:
/// 1. Tries `check.torproject.org/api/ip`.
/// 2. If unreachable/rate-limited, falls back to plain-text IP endpoints and compares
///    against Tor's built exit relay IPs from ControlPort (`GETINFO ns/id/<FP>`)
///    OR against the known pre-tunnel `before_ip` baseline.
pub fn verify_transparent_tunnel_with_baseline<F>(before_ip: Option<&str>, log_fn: F) -> Result<IpInfo>
where
    F: FnMut(String),
{
    let timeouts = [
        Duration::from_secs(12),
        Duration::from_secs(18),
        Duration::from_secs(25),
    ];
    let baseline = before_ip.map(str::to_string);
    let mode_label = std::cell::Cell::new(0u8); // 0 = torproject, 1 = consensus, 2 = baseline

    let mut info = verify_transparent_tunnel_custom(
        log_fn,
        |timeout| {
            mode_label.set(0);
            match query_tor_check_endpoint(true, timeout) {
                Ok(res) => Ok(res),
                Err(primary_err) => {
                    if let Ok(fallback) = try_endpoints(true, None, timeout) {
                        let exit_ips = crate::control::get_built_exit_ips();
                        if exit_ips.iter().any(|e| e == &fallback.ip) {
                            mode_label.set(1);
                            return Ok((fallback.ip, true));
                        }
                        if let Some(ref base) = baseline {
                            mode_label.set(2);
                            let diff = fallback.ip != *base;
                            return Ok((fallback.ip, diff));
                        }
                    }
                    Err(primary_err)
                }
            }
        },
        crate::control::send_signal_newnym,
        log_failure_diagnostics,
        &timeouts,
        Duration::from_secs(2),
    )?;

    match mode_label.get() {
        1 => info.label = format!("{} [Tor Exit · consensus]", info.ip),
        2 => info.label = format!("{} [Verified ≠ baseline]", info.ip),
        _ => {}
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_tor_check_json() {
        let json = r#"{"IsTor": true, "IP": "185.220.101.5"}"#;
        let (ip, is_tor) = parse_tor_check_json(json).expect("parsed");
        assert_eq!(ip, "185.220.101.5");
        assert!(is_tor);
    }

    #[test]
    fn test_verify_mock_retry_succeeds() {
        let mut attempt = 0;
        let mut logs = Vec::new();
        let timeouts = [Duration::from_millis(1), Duration::from_millis(2)];
        let res = verify_transparent_tunnel_custom(
            |l| logs.push(l),
            |_t| {
                attempt += 1;
                if attempt == 1 {
                    anyhow::bail!("timed out");
                } else {
                    Ok(("185.220.101.5".into(), true))
                }
            },
            || Ok(()),
            |_| {},
            &timeouts,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(res.ip, "185.220.101.5");
    }
}
