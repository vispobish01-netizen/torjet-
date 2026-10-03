//! Public-IP path verification.
//!
//! The health system deliberately uses a plain-text IP endpoint instead of a
//! geo-IP JSON endpoint. Geo-IP providers frequently answer Tor exits with
//! 403/HTML, which used to make a healthy transparent path look broken.

use anyhow::{Context, Result};
use std::net::IpAddr;
use std::process::Command;
use std::time::Duration;

use crate::paths::SOCKS_PORT;

#[derive(Debug, Clone, Default)]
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

fn curl_raw(as_nobody: bool, args: &[&str], timeout: Duration) -> Result<String> {
    let timeout_s = timeout.as_secs().to_string();
    let mut full: Vec<&str> = vec!["-4", "-fsS", "--max-time", &timeout_s];
    full.extend_from_slice(args);

    let mut cmd = Command::new("curl");
    cmd.args(&full);

    // If running as root and testing unprivileged redirection, drop UID to nobody
    // directly via kernel syscall without spawning sudo.
    // If running as an ordinary user, the process is already unprivileged.
    if as_nobody && unsafe { libc::geteuid() } == 0 {
        use std::os::unix::process::CommandExt;
        cmd.uid(65534); // nobody
        cmd.gid(65534);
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
    if text.is_empty() { anyhow::bail!("curl returned no IP"); }
    let ip: IpAddr = text.parse().with_context(|| format!("endpoint returned non-IP text: {text:?}"))?;
    if !ip.is_ipv4() { anyhow::bail!("endpoint returned non-IPv4 address: {ip}"); }
    Ok(ip.to_string())
}

fn try_endpoints(as_nobody: bool, proxy: Option<String>, timeout: Duration) -> Result<IpInfo> {
    let endpoints = [
        "https://api.ipify.org",
        "https://icanhazip.com",
        "https://checkip.amazonaws.com",
        "https://ipinfo.io/ip",
    ];
    let mut last = None;
    for endpoint in endpoints {
        let mut args: Vec<&str> = Vec::new();
        let proxy_owned = proxy.clone();
        if let Some(ref p) = proxy_owned { args.extend(["--socks5-hostname", p.as_str()]); }
        args.push(endpoint);
        match curl_text(as_nobody, &args, timeout) {
            Ok(ip) => return Ok(IpInfo { label: ip.clone(), ip }),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no IP endpoints available")))
}

/// Valid only while the tunnel is inactive. Once the transparent redirect is
/// enabled, even this test user is intentionally redirected through Tor.
pub fn lookup_direct() -> Result<IpInfo> {
    try_endpoints(false, None, Duration::from_secs(5))
}

/// Explicit SOCKS path. This bypasses iptables and proves Tor's SOCKS
/// listener can build a usable circuit.
pub fn lookup_via_tor() -> Result<IpInfo> {
    try_endpoints(false, Some(format!("127.0.0.1:{SOCKS_PORT}")), Duration::from_secs(8))
}

/// Plain HTTP client as unprivileged user; no proxy flags are supplied. If this
/// returns a Tor exit IP, the OUTPUT redirect really works.
pub fn lookup_via_transparent_tunnel() -> Result<IpInfo> {
    try_endpoints(true, None, Duration::from_secs(8))
}

/// Independent proof that the transparent path really exits through Tor:
/// asks the Tor Project's own checker (unprivileged, no proxy flags — same
/// path as any ordinary app). Only used when there is no pre-tunnel IP
/// baseline to compare against; returns None if it couldn't be determined.
pub fn confirm_tor_exit() -> Option<bool> {
    let body = curl_raw(true, &["https://check.torproject.org/api/ip"], Duration::from_secs(8)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&body).ok()?;
    v.get("IsTor")?.as_bool()
}
