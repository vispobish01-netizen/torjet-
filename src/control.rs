use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use crate::paths::{CONTROL_PORT, COOKIE_PATH, DATA_DIR};

const COOKIE_LEN: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CircuitHop {
    pub nick: String,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CircuitInfo {
    pub id: String,
    pub status: String,
    pub route: String,
    pub purpose: String,
    pub exit_fingerprint: Option<String>,
    #[serde(default)]
    pub hops: Vec<CircuitHop>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StreamInfo {
    pub id: String,
    pub status: String,
    pub circuit_id: String,
    pub target: String,
}

fn cookie_hex() -> Result<String> {
    let run_cookie = Path::new(COOKIE_PATH);
    let target = if run_cookie.exists() {
        run_cookie.to_path_buf()
    } else {
        Path::new(DATA_DIR).join("control_auth_cookie")
    };
    let bytes = fs::read(&target).with_context(|| format!("reading {}", target.display()))?;
    if bytes.len() != COOKIE_LEN {
        bail!(
            "{} is {} bytes, expected {COOKIE_LEN} — stale file?",
            target.display(),
            bytes.len()
        );
    }
    Ok(bytes.iter().map(|b| format!("{b:02X}")).collect())
}

pub struct ControlClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl ControlClient {
    pub fn connect() -> Result<Self> {
        let stream = TcpStream::connect(("127.0.0.1", CONTROL_PORT))
            .context("connecting to Tor ControlPort — is tor running?")?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        let read_stream = stream.try_clone().context("cloning control socket for reader")?;
        let mut client = Self {
            reader: BufReader::new(read_stream),
            writer: stream,
        };
        client.authenticate()?;
        Ok(client)
    }

    fn authenticate(&mut self) -> Result<()> {
        let cookie = cookie_hex()?;
        let resp = self.send_cmd(&format!("AUTHENTICATE {cookie}"))?;
        if !resp.starts_with("250") {
            bail!("ControlPort auth failed: {}", resp.trim());
        }
        Ok(())
    }

    fn send_cmd(&mut self, cmd: &str) -> Result<String> {
        self.writer.write_all(cmd.as_bytes())?;
        self.writer.write_all(b"\r\n")?;
        self.writer.flush()?;
        read_control_reply(&mut self.reader)
    }

    pub fn new_identity(&mut self) -> Result<()> {
        let resp = self.send_cmd("SIGNAL NEWNYM")?;
        if !resp.starts_with("250") {
            bail!("NEWNYM failed: {}", resp.trim());
        }
        Ok(())
    }

    pub fn close_circuit(&mut self, circuit_id: &str) -> Result<()> {
        if circuit_id.is_empty() || !circuit_id.chars().all(|c| c.is_ascii_digit()) {
            bail!("invalid circuit id `{circuit_id}`");
        }
        let resp = self.send_cmd(&format!("CLOSECIRCUIT {circuit_id}"))?;
        if !resp.starts_with("250") {
            bail!("CLOSECIRCUIT {circuit_id} failed: {}", resp.trim());
        }
        Ok(())
    }

    pub fn enrich_circuits(
        &mut self,
        circuits: &mut [CircuitInfo],
        geo_cache: &mut HashMap<String, (Option<String>, Option<String>)>,
    ) {
        if geo_cache.len() > 512 {
            geo_cache.clear();
        }
        for circ in circuits.iter_mut().filter(|c| c.status == "BUILT").take(12) {
            for hop in &mut circ.hops {
                let Some(ref fp) = hop.fingerprint else {
                    continue;
                };
                if let Some((ip, cc)) = geo_cache.get(fp) {
                    hop.ip = ip.clone();
                    hop.country = cc.clone();
                    continue;
                }
                let ip = self
                    .send_cmd(&format!("GETINFO ns/id/{fp}"))
                    .ok()
                    .and_then(|r| parse_ns_r_line_ip(&r));
                let cc = ip.as_ref().and_then(|addr| {
                    self.send_cmd(&format!("GETINFO ip-to-country/{addr}"))
                        .ok()
                        .and_then(|r| parse_ip_to_country(&r, addr))
                });
                hop.ip = ip.clone();
                hop.country = cc.clone();
                geo_cache.insert(fp.clone(), (ip, cc));
            }
        }
    }

    pub fn get_circuit_status(&mut self) -> Result<String> {
        self.send_cmd("GETINFO circuit-status")
    }

    pub fn get_circuits(&mut self) -> Result<Vec<CircuitInfo>> {
        let resp = self.get_circuit_status()?;
        Ok(parse_circuits(&resp))
    }

    pub fn get_streams(&mut self) -> Result<Vec<StreamInfo>> {
        let resp = self.send_cmd("GETINFO stream-status")?;
        Ok(parse_streams(&resp))
    }

    pub fn get_traffic(&mut self) -> Result<(u64, u64)> {
        let resp = self.send_cmd("GETINFO traffic/read traffic/written")?;
        let read = extract_value(&resp, "traffic/read").context("no traffic/read in response")?;
        let written =
            extract_value(&resp, "traffic/written").context("no traffic/written in response")?;
        Ok((read, written))
    }

    pub fn get_circuit_route(&mut self) -> Result<Option<String>> {
        let resp = self.send_cmd("GETINFO circuit-status")?;
        Ok(parse_circuit_route_response(&resp))
    }

    /// Queries Tor's consensus (`GETINFO ns/id/<FP>`) for every built GENERAL
    /// circuit's exit relay IP address. Used to independently verify that an
    /// external IP check really exited via an active Tor exit relay even if
    /// `check.torproject.org` is rate-limited or `before_ip` is unknown.
    pub fn get_built_exit_ips(&mut self) -> Vec<String> {
        let Ok(circuits) = self.get_circuits() else {
            return Vec::new();
        };
        let mut ips = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for c in circuits {
            if c.status == "BUILT" && c.purpose == "GENERAL" {
                if let Some(fp) = c.exit_fingerprint {
                    if let Ok(resp) = self.send_cmd(&format!("GETINFO ns/id/{fp}")) {
                        if let Some(ip) = parse_ns_r_line_ip(&resp) {
                            if seen.insert(ip.clone()) {
                                ips.push(ip);
                            }
                        }
                    }
                }
            }
        }
        ips
    }

    pub fn is_ready_for_traffic(&mut self) -> Result<bool> {
        let resp = self.send_cmd("GETINFO status/circuit-established status/bootstrap-phase")?;
        let circuit_ok = parse_circuit_established(&resp);
        let progress = parse_bootstrap_progress(&resp).unwrap_or(0);
        Ok(circuit_ok && progress >= 100)
    }
}

fn read_control_reply<R: BufRead>(reader: &mut R) -> Result<String> {
    let mut acc = String::new();
    let mut line = String::new();
    let mut in_data_block = false;

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            if acc.is_empty() {
                bail!("ControlPort connection closed unexpectedly");
            }
            break;
        }
        acc.push_str(&line);

        if in_data_block {
            if line == ".\r\n" || line == ".\n" {
                in_data_block = false;
            }
            continue;
        }

        let bytes = line.as_bytes();
        if bytes.len() >= 4 && bytes[..3].iter().all(u8::is_ascii_digit) {
            if bytes[3] == b'+' {
                in_data_block = true;
            } else if bytes[3] == b' ' {
                break;
            }
        }
    }
    Ok(acc)
}

pub fn send_signal_newnym() -> Result<()> {
    let mut client = ControlClient::connect()?;
    client.new_identity()
}

pub fn close_circuit_by_id(id: &str) -> Result<()> {
    let mut client = ControlClient::connect()?;
    client.close_circuit(id)
}

pub fn get_circuit_status_raw() -> Result<String> {
    let mut client = ControlClient::connect()?;
    client.get_circuit_status()
}

pub fn get_built_exit_ips() -> Vec<String> {
    ControlClient::connect()
        .map(|mut c| c.get_built_exit_ips())
        .unwrap_or_default()
}

pub fn wait_for_circuit_ready(timeout: Duration) -> Result<()> {
    let start = std::time::Instant::now();
    let mut last_err = String::from("could not connect to Tor control port");
    let mut client: Option<ControlClient> = None;

    while start.elapsed() < timeout {
        if client.is_none() {
            match ControlClient::connect() {
                Ok(c) => client = Some(c),
                Err(e) => last_err = e.to_string(),
            }
        }
        if let Some(c) = client.as_mut() {
            match c.is_ready_for_traffic() {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    last_err = "circuit not yet established or bootstrap < 100%".into();
                }
                Err(e) => {
                    last_err = e.to_string();
                    client = None;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    bail!("timed out waiting for usable Tor circuit ({timeout:?}): {last_err}")
}

pub fn parse_circuit_established(resp: &str) -> bool {
    extract_value(resp, "status/circuit-established") == Some(1)
}

pub fn parse_bootstrap_progress(resp: &str) -> Option<u32> {
    for line in resp.lines() {
        if line.contains("status/bootstrap-phase=") || line.contains("BOOTSTRAP") {
            if let Some(pos) = line.find("PROGRESS=") {
                let rest = &line[pos + "PROGRESS=".len()..];
                let num_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(p) = num_str.parse::<u32>() {
                    return Some(p);
                }
            }
        }
    }
    None
}

pub fn parse_circuits(resp: &str) -> Vec<CircuitInfo> {
    let mut out = Vec::new();
    for line in resp.lines() {
        let mut parts = line.split_whitespace();
        let Some(id) = parts.next() else { continue };
        if !id.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let status = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        if path.is_empty() || path.contains('=') {
            continue;
        }
        if line.contains("ONEHOP_TUNNEL") || line.contains("PURPOSE=CIRCUIT_PADDING") {
            continue;
        }
        let mut purpose = "OTHER".to_string();
        for tok in line.split_whitespace() {
            if let Some(p) = tok.strip_prefix("PURPOSE=") {
                purpose = p.to_string();
                break;
            }
        }
        let raw_hops: Vec<&str> = path.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
        if raw_hops.len() < 2 {
            continue;
        }
        let hops: Vec<CircuitHop> = raw_hops.iter().map(|hop| parse_circuit_hop(hop)).collect();
        let exit_fp = hops.last().and_then(|h| h.fingerprint.clone());
        let route = hops
            .iter()
            .map(|h| h.nick.as_str())
            .collect::<Vec<_>>()
            .join(" → ");

        out.push(CircuitInfo {
            id: id.to_string(),
            status: status.to_string(),
            route,
            purpose,
            exit_fingerprint: exit_fp,
            hops,
        });
    }
    out
}

pub fn parse_streams(resp: &str) -> Vec<StreamInfo> {
    let mut out = Vec::new();
    for line in resp.lines() {
        let mut parts = line.split_whitespace();
        let Some(id) = parts.next() else { continue };
        if !id.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Some(status) = parts.next() else { continue };
        let Some(circuit_id) = parts.next() else { continue };
        let Some(target) = parts.next() else { continue };
        out.push(StreamInfo {
            id: id.to_string(),
            status: status.to_string(),
            circuit_id: circuit_id.to_string(),
            target: target.to_string(),
        });
    }
    out
}

pub fn parse_ns_r_line_ip(resp: &str) -> Option<String> {
    for line in resp.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("r ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            // r <Nick> <Ident> <Digest> <Date> <Time> <IP> <ORPort> <DirPort>
            if parts.len() >= 6 && parts[5].parse::<std::net::IpAddr>().is_ok() {
                return Some(parts[5].to_string());
            }
        }
    }
    None
}

fn parse_circuit_hop(hop: &str) -> CircuitHop {
    let stripped = hop.strip_prefix('$').unwrap_or(hop);
    let fp_cand = stripped.split(['~', '=']).next().unwrap_or("");
    let fingerprint = if fp_cand.len() == 40 && fp_cand.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(fp_cand.to_string())
    } else {
        None
    };
    let nick = if let Some((_, n)) = hop.split_once('~') {
        n.to_string()
    } else if let Some(s) = hop.strip_prefix('$') {
        format!("${}", s.chars().take(8).collect::<String>())
    } else {
        hop.chars().take(12).collect()
    };
    CircuitHop {
        nick,
        fingerprint,
        ip: None,
        country: None,
    }
}

pub fn parse_ip_to_country(resp: &str, ip: &str) -> Option<String> {
    let key = format!("ip-to-country/{ip}=");
    for line in resp.lines() {
        let Some(rest) = line.strip_prefix("250-").or_else(|| line.strip_prefix("250 ")) else {
            continue;
        };
        if let Some(val) = rest.strip_prefix(&key) {
            let cc = val.trim().to_ascii_uppercase();
            if cc.len() == 2 && cc.chars().all(|c| c.is_ascii_alphabetic()) {
                return Some(cc);
            }
        }
    }
    None
}

pub fn parse_circuit_route_response(resp: &str) -> Option<String> {
    let circuits = parse_circuits(resp);
    if let Some(general) = circuits
        .iter()
        .find(|c| c.status == "BUILT" && c.purpose == "GENERAL")
    {
        return Some(general.route.clone());
    }
    circuits
        .into_iter()
        .find(|c| c.status == "BUILT")
        .map(|c| c.route)
}

fn extract_value(resp: &str, key: &str) -> Option<u64> {
    for line in resp.lines() {
        if let Some(rest) = line.strip_prefix(&format!("250-{key}=")) {
            return rest.trim().parse().ok();
        }
        if let Some(rest) = line.strip_prefix(&format!("250+{key}=")) {
            return rest.trim().parse().ok();
        }
        if let Some(rest) = line.strip_prefix(&format!("250 {key}=")) {
            return rest.trim().parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_value_standard() {
        let resp = "250-traffic/read=1234567\r\n250 traffic/written=7654321\r\n";
        assert_eq!(extract_value(resp, "traffic/read"), Some(1234567));
    }

    #[test]
    fn test_parse_circuits_and_exit_fp() {
        let resp = "250+circuit-status=\r\n\
            1 BUILT $10A6CD36A537FCE513A322361547444B393989F0~GuardRelay,$BFE712113A72899AD685764B211FACD30FF52C31~MiddleRelay,$D9A82D2F9C2F65A18407B1D2B764F130847F8B5D~ExitRelay PURPOSE=GENERAL\r\n\
            .\r\n250 OK\r\n";
        let circuits = parse_circuits(resp);
        assert_eq!(circuits.len(), 1);
        assert_eq!(circuits[0].route, "GuardRelay → MiddleRelay → ExitRelay");
        assert_eq!(
            circuits[0].exit_fingerprint.as_deref(),
            Some("D9A82D2F9C2F65A18407B1D2B764F130847F8B5D")
        );
    }

    #[test]
    fn test_parse_streams() {
        let resp = "250+stream-status=\r\n\
            17 SUCCEEDED 12 api.ipify.org:443\r\n\
            18 NEW 0 duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion:443\r\n\
            .\r\n250 OK\r\n";
        let streams = parse_streams(resp);
        assert_eq!(streams.len(), 2);
        assert_eq!(streams[0].status, "SUCCEEDED");
        assert_eq!(streams[0].circuit_id, "12");
        assert_eq!(streams[0].target, "api.ipify.org:443");
    }

    #[test]
    fn test_parse_ns_r_line_ip() {
        let resp = "250+ns/id/D9A82D2F=\r\n\
            r ExitRelay abc def 2026-11-27 12:00:00 185.220.101.5 9001 9030\r\n\
            s Exit Fast Running Valid\r\n\
            .\r\n250 OK\r\n";
        assert_eq!(parse_ns_r_line_ip(resp).as_deref(), Some("185.220.101.5"));
    }

    #[test]
    fn test_read_control_reply_three_digit_circuit_id() {
        let wire = b"250+circuit-status=\r\n\
100 BUILT $10A6CD36A537FCE513A322361547444B393989F0~Guard,$BFE712113A72899AD685764B211FACD30FF52C31~Exit PURPOSE=GENERAL\r\n\
.\r\n\
250 OK\r\n\
250-traffic/read=42\r\n\
250 traffic/written=84\r\n";

        let mut reader = std::io::BufReader::new(&wire[..]);
        let first = read_control_reply(&mut reader).expect("first reply");
        assert!(first.contains("100 BUILT"));
        let second = read_control_reply(&mut reader).expect("second reply");
        assert_eq!(extract_value(&second, "traffic/read"), Some(42));
        assert_eq!(extract_value(&second, "traffic/written"), Some(84));
    }

    #[test]
    fn test_parse_ip_to_country() {
        let resp = "250-ip-to-country/185.220.101.5=de\r\n250 OK\r\n";
        assert_eq!(
            parse_ip_to_country(resp, "185.220.101.5").as_deref(),
            Some("DE")
        );
        let unknown = "250-ip-to-country/127.0.0.1=??\r\n250 OK\r\n";
        assert_eq!(parse_ip_to_country(unknown, "127.0.0.1"), None);
    }
}
