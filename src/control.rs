use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use crate::paths::{CONTROL_PORT, DATA_DIR};

const COOKIE_LEN: usize = 32;

fn cookie_hex() -> Result<String> {
    let run_cookie = Path::new(crate::paths::RUN_DIR).join("control_auth_cookie");
    let target = if run_cookie.exists() {
        run_cookie
    } else {
        Path::new(DATA_DIR).join("control_auth_cookie")
    };
    let bytes = fs::read(&target).with_context(|| format!("reading {}", target.display()))?;
    if bytes.len() != COOKIE_LEN {
        bail!("{} is {} bytes, expected {COOKIE_LEN} — stale file?", target.display(), bytes.len());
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
        self.read_reply()
    }

    fn read_reply(&mut self) -> Result<String> {
        let mut acc = String::new();
        let mut line = String::new();
        
        loop {
            line.clear();
            let n = self.reader.read_line(&mut line)?;
            if n == 0 {
                if acc.is_empty() {
                    bail!("ControlPort connection closed unexpectedly");
                }
                break;
            }
            acc.push_str(&line);
            
            let bytes = line.as_bytes();
            if bytes.len() >= 4 && bytes[..3].iter().all(u8::is_ascii_digit) && bytes[3] == b' ' {
                break;
            }
        }
        Ok(acc)
    }

    pub fn new_identity(&mut self) -> Result<()> {
        let resp = self.send_cmd("SIGNAL NEWNYM")?;
        if !resp.starts_with("250") {
            bail!("NEWNYM failed: {}", resp.trim());
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn shutdown(&mut self) -> Result<()> {
        let _ = self.send_cmd("SIGNAL SHUTDOWN")?;
        Ok(())
    }

    pub fn get_traffic(&mut self) -> Result<(u64, u64)> {
        let resp = self.send_cmd("GETINFO traffic/read traffic/written")?;
        let read = extract_value(&resp, "traffic/read").context("no traffic/read in response")?;
        let written = extract_value(&resp, "traffic/written").context("no traffic/written in response")?;
        Ok((read, written))
    }

    pub fn get_circuit_route(&mut self) -> Result<Option<String>> {
        let resp = self.send_cmd("GETINFO circuit-status")?;
        // A one-hop directory-fetch circuit can be BUILT before the real
        // multi-hop circuit is, and used to win here just by appearing
        // first — showing a misleading single-relay "route" in the UI.
        // Prefer a general-purpose (actual user-traffic) circuit; fall
        // back to the first BUILT circuit of any purpose if none exists
        // yet, so something still shows up early on.
        let mut fallback: Option<String> = None;
        for line in resp.lines() {
            let mut parts = line.split_whitespace();
            let _id = parts.next();
            let status = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");
            if status != "BUILT" || path.is_empty() {
                continue;
            }

            let hops: Vec<&str> = path
                .split(',')
                .filter_map(|hop| hop.rsplit('~').next())
                .collect();
            if hops.is_empty() {
                continue;
            }
            let joined = hops.join(" → ");
            if line.contains("PURPOSE=GENERAL") {
                return Ok(Some(joined));
            }
            fallback.get_or_insert(joined);
        }
        Ok(fallback)
    }
}

fn extract_value(resp: &str, key: &str) -> Option<u64> {
    for line in resp.lines() {
        if let Some(rest) = line.strip_prefix(&format!("250-{key}=")) {
            return rest.trim().parse().ok();
        }
        if let Some(rest) = line.strip_prefix(&format!("250+{key}=")) {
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
    fn test_extract_value_missing() {
        let resp = "250-something/else=100\r\n250 OK\r\n";
        assert_eq!(extract_value(resp, "traffic/read"), None);
    }
}