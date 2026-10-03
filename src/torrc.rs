//! Generation of the on-disk torrc and parsing of Bridge lines out of it
//! (used by the Bridges panel and `torjet bridge-test`).

use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

use crate::paths::*;

/// A default torrc. Deliberately conservative: no CircuitStreamTimeout /
/// LearnCircuitBuildTimeout tuning, since in practice that kind of
/// "speed tuning" is what breaks bridge bootstrapping on restricted
/// networks. Bridge lines are left as commented examples — real ones
/// belong in /etc/torjet/torrc (edit with `sudo torjet edit`).
///
/// No `User` directive here on purpose: torjet already launches tor via
/// `sudo -u torjet-tor`, so the process is that user from the moment it
/// starts — adding `User torjet-tor` on top of that is redundant (and,
/// on some setups, has caused issues since Tor doesn't actually need to
/// change uid when it's already running as the target user). Same
/// reasoning for `PidFile`: torjet tracks the process directly via its
/// own child-process handle, never by reading a pid file.
pub fn default_torrc() -> String {
    format!(
        r#"# torjet managed torrc
# Edit freely — this file is never overwritten automatically.
# Apply changes with: ctrl+v inside the TUI to edit, then ctrl+z twice to restart Tor

DataDirectory {data_dir}
RunAsDaemon 0
Log notice stdout

SocksPort 127.0.0.1:{socks_port}
TransPort 127.0.0.1:{trans_port}
TransProxyType default
DNSPort 127.0.0.1:{dns_port}
VirtualAddrNetwork {vnet}
AutomapHostsOnResolve 1
MaxCircuitDirtiness 3600
SafeLogging 1
# Keep Tor itself on IPv4 so the system-wide IPv6 block cannot interfere
# with circuit building or create an unexpected IPv6 egress path.
ClientUseIPv6 0

ControlPort 127.0.0.1:{control_port}
CookieAuthentication 1
CookieAuthFileGroupReadable 0

# Pluggable transports (uncomment to use obfs4/webtunnel bridges — not
# needed for vanilla bridges, which work with just UseBridges 1 below)
# ClientTransportPlugin obfs4 exec {lyrebird_bin}
# ClientTransportPlugin webtunnel exec {lyrebird_bin}
UseBridges 0

# Example bridge lines — replace with real ones from
# https://bridges.torproject.org and set `UseBridges 1` above.
# You can mix any combination of these in the same torrc:
# Bridge obfs4 X.X.X.X:PORT FINGERPRINT cert=... iat-mode=0
# Bridge webtunnel X.X.X.X:PORT FINGERPRINT url=...
# Bridge X.X.X.X:PORT FINGERPRINT                      # vanilla, no transport needed

ExitNodes {{US}}
# Uncomment and adjust to exclude your own country's relays as entry/exit:
# ExcludeNodes {{IR}}
# StrictNodes 1 makes ExitNodes a hard requirement instead of a soft
# preference — without this, Tor is free to pick a non-US exit anyway
# whenever building a circuit through a US one isn't convenient (this
# is why "ExitNodes {{US}}" alone doesn't guarantee a US exit IP). The
# tradeoff: if the bridge/relay combination you're using can't reach
# enough US exits, circuits can fail to build at all instead of falling
# back. If that happens, comment this back out.
StrictNodes 1
"#,
        data_dir = DATA_DIR,
        socks_port = SOCKS_PORT,
        trans_port = TRANS_PORT,
        dns_port = DNS_PORT,
        control_port = CONTROL_PORT,
        vnet = VIRTUAL_ADDR_NET,
        lyrebird_bin = find_lyrebird_bin(),
    )
}

/// Ensure a torrc exists, writing the default one if it doesn't.
/// Never clobbers an existing file.
pub fn ensure_exists() -> Result<()> {
    fs::create_dir_all(CONFIG_DIR).context("creating /etc/torjet")?;
    if !Path::new(TORRC_PATH).exists() {
        fs::write(TORRC_PATH, default_torrc()).context("writing default torrc")?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct BridgeLine {
    pub transport: String,
    pub address: String,
    #[allow(dead_code)]
    pub raw: String,
}

/// Pull out all uncommented `Bridge ...` lines from the active torrc,
/// for display in the Bridges panel / `bridge-test`.
pub fn parse_bridges() -> Result<Vec<BridgeLine>> {
    let content = fs::read_to_string(TORRC_PATH).unwrap_or_default();
    let mut bridges = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("Bridge ") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        // Transport-based: `Bridge obfs4 IP:PORT FINGERPRINT ...`
        // Vanilla (no pluggable transport): `Bridge IP:PORT FINGERPRINT`
        // Tell them apart by whether the second token looks like an
        // address (host:port) rather than a transport name.
        if looks_like_address(parts[1]) {
            bridges.push(BridgeLine {
                transport: "vanilla".to_string(),
                address: parts[1].to_string(),
                raw: trimmed.to_string(),
            });
        } else if parts.len() >= 3 {
            bridges.push(BridgeLine {
                transport: parts[1].to_string(),
                address: parts[2].to_string(),
                raw: trimmed.to_string(),
            });
        }
    }
    Ok(bridges)
}

/// Rough "is this an IP:port (or [ipv6]:port)" check — good enough to
/// distinguish a bridge address from a transport name like `obfs4`,
/// `webtunnel`, or `snowflake`, none of which contain a colon.
fn looks_like_address(s: &str) -> bool {
    if let Some((host, port)) = s.rsplit_once(':') {
        !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty()
    } else {
        false
    }
}

#[allow(dead_code)]
pub fn uses_bridges() -> bool {
    let content = fs::read_to_string(TORRC_PATH).unwrap_or_default();
    content
        .lines()
        .map(|l| l.trim())
        .any(|l| l == "UseBridges 1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_looks_like_address() {
        assert!(looks_like_address("1.2.3.4:443"));
        assert!(looks_like_address("192.168.1.1:9001"));
        assert!(looks_like_address("[2001:db8::1]:80"));
        assert!(!looks_like_address("obfs4"));
        assert!(!looks_like_address("webtunnel"));
        assert!(!looks_like_address("snowflake"));
        assert!(!looks_like_address("1.2.3.4"));
        assert!(!looks_like_address(":443"));
        assert!(!looks_like_address("1.2.3.4:"));
    }

    #[test]
    fn test_default_torrc_contains_required_directives() {
        let rc = default_torrc();
        assert!(rc.contains("TransPort 127.0.0.1:9040"));
        assert!(rc.contains("DNSPort 127.0.0.1:5353"));
        assert!(rc.contains("SocksPort 127.0.0.1:9050"));
        assert!(rc.contains("ControlPort 127.0.0.1:9051"));
        assert!(rc.contains("AutomapHostsOnResolve 1"));
    }
}
