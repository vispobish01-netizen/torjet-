// Unified Health: runtime + Tor + network + leak protection checks.
use std::net::{TcpStream, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::paths::{CONTROL_PORT, DATA_DIR, DNS_PORT, SOCKS_PORT, TORRC_PATH, TRANS_PORT};

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub passed: bool,
    pub blocking: bool,
    pub detail: String,
}

/// Full live health snapshot.
///
/// This intentionally includes the checks exposed by `torjet status` and the
/// important leak-protection checks as well.  The source of truth is the live
/// kernel/filesystem/network state, not TUI memory.
/// `before_ip`, when known, is the public IP captured once at startup,
/// before the tunnel was ever enabled — the real, non-Tor baseline.
pub fn run(before_ip: Option<&str>) -> Vec<Check> {
    let mut checks = vec![
        // Runtime / dependencies
        binary_check("Tor binary", crate::paths::find_tor_bin()),
        file_check("Tor config", TORRC_PATH),
        dir_check("Tor data directory", DATA_DIR),
        command_check("iptables", "iptables", &["--version"]),
        command_check("ip6tables", "ip6tables", &["--version"]),
        command_check("curl", "curl", &["--version"]),
        command_check("ss", "ss", &["--version"]),
        process_check(),

        // Tor listeners
        tcp_check("SOCKS :9050", SOCKS_PORT),
        tcp_check("TransPort :9040", TRANS_PORT),
        dns_port_check(),
        tcp_check("Control :9051", CONTROL_PORT),
        control_auth_check(),
    ];

    // These are the exact kernel-level states previously exposed by
    // `torjet status`. Keeping them here prevents the health screen from
    // disagreeing with the status command after a crash or manual changes.
    let status = crate::network::current_status();

    let trans_ok = crate::network::transparent_hook_active();
    checks.push(Check {
        name: "Leak: transparent redirect",
        passed: trans_ok,
        blocking: status.tunnel_chain_active,
        detail: if trans_ok {
            format!("TORJET_TRANS hooked into OUTPUT · {} packets", status.tunnel_packet_count)
        } else {
            "TORJET_TRANS chain/hook is incomplete".into()
        },
    });

    let proto_ok = crate::network::protocol_block_active();
    checks.push(Check {
        name: "Leak: protocol block",
        passed: proto_ok,
        blocking: status.tunnel_chain_active,
        detail: if proto_ok {
            "TORJET_PROTOBLOCK hooked · non-DNS UDP/ICMP blocked".into()
        } else {
            "protocol block chain/hook is incomplete".into()
        },
    });

    let egress_ok = status.egress_guard_active;
    checks.push(Check {
        name: "Leak: TCP egress guard",
        passed: egress_ok,
        blocking: status.tunnel_chain_active,
        detail: if egress_ok {
            "public TCP/UDP/ICMP cannot bypass transparent mode".into()
        } else {
            "fail-closed egress guard is not active".into()
        },
    });

    let ipv6_ok = crate::network::ipv6_block_active();
    checks.push(Check {
        name: "Leak: IPv6 block",
        passed: ipv6_ok,
        blocking: status.tunnel_chain_active,
        detail: if ipv6_ok {
            "IPv6 egress block hooked into OUTPUT".into()
        } else {
            "IPv6 egress block is not active".into()
        },
    });

    checks.push(Check {
        name: "State: clean snapshot",
        passed: !status.snapshot_present || status.tunnel_chain_active || status.protoblock_active || status.ipv6_blocked,
        blocking: status.tunnel_chain_active,
        detail: if status.snapshot_present {
            "pre-torjet firewall snapshot exists".into()
        } else {
            "no stale pre-torjet snapshot".into()
        },
    });

    // DNS leak check: same source used by the health system.
    let dns_ok = crate::dns::is_self_contained();
    checks.push(Check {
        name: "Leak: DNS containment",
        passed: dns_ok || !status.tunnel_chain_active,
        blocking: status.tunnel_chain_active,
        detail: if dns_ok {
            "resolv.conf points to torjet's local resolver".into()
        } else {
            "system resolver is not pointed at torjet".into()
        },
    });

    // Only generate an external request when the transparent tunnel is active.
    // Running this check while disconnected would itself create direct traffic.
    if status.tunnel_chain_active {
        let socks = crate::ipcheck::lookup_via_tor();
        let trans = crate::ipcheck::lookup_via_transparent_tunnel();
        let circuit = crate::control::ControlClient::connect().and_then(|mut c| c.get_circuit_route());
        // BUG FIX: this used to require `s.ip == t.ip` — the SOCKS test
        // request and the transparent-redirect test request are two
        // independent streams, and Tor deliberately does NOT guarantee
        // independent streams share a circuit (that's what stream
        // isolation is for) — different circuits routinely pick different
        // exit relays, so different exit IPs between them is expected,
        // normal behavior, not a leak signal. Requiring equality made this
        // check fail intermittently on a perfectly healthy, fully-tunneled
        // connection (seen in practice: transparent=204.8.96.148,
        // SOCKS=204.8.96.65, circuit BUILT, egress guard + IPv6 block both
        // active — a real false positive). The actual leak-relevant
        // question is whether the transparent path's IP differs from the
        // real, pre-tunnel public IP; compare against that baseline
        // instead of against an unrelated second Tor circuit.
        let leaked: Option<bool> = match (&trans, before_ip) {
            (Ok(t), Some(b)) => Some(t.ip == b),
            _ => None,
        };
        match (socks, trans, circuit, leaked) {
            (Ok(s), Ok(t), Ok(Some(route)), Some(false)) => checks.push(Check {
                name: "Leak: real traffic path",
                passed: true,
                blocking: true,
                detail: format!(
                    "transparent={} (≠ pre-tunnel IP) · SOCKS={} · circuit BUILT · TCP/UDP fail-closed · {}",
                    t.ip, s.ip, route
                ),
            }),
            (Ok(s), Ok(t), Ok(Some(route)), None) => checks.push(Check {
                name: "Leak: real traffic path",
                passed: status.egress_guard_active && status.ipv6_blocked,
                blocking: true,
                detail: format!(
                    "transparent={} · SOCKS={} · circuit BUILT · TCP/UDP fail-closed · {} (no pre-tunnel baseline to compare against — different exit IPs between independent circuits is normal)",
                    t.ip, s.ip, route
                ),
            }),
            (Ok(s), Ok(t), Ok(Some(route)), Some(true)) => checks.push(Check {
                name: "Leak: real traffic path",
                passed: false,
                blocking: true,
                detail: format!("LEAK: transparent path returned the pre-tunnel public IP ({}) — traffic is not going through Tor. SOCKS={} · {}", t.ip, s.ip, route),
            }),
            (Ok(s), Ok(t), Ok(None), leaked) => checks.push(Check {
                name: "Leak: real traffic path", passed: false, blocking: true,
                detail: format!("IP path works but no BUILT circuit yet; transparent={} SOCKS={}{}", t.ip, s.ip, if leaked == Some(true) { " — WARNING: matches pre-tunnel IP" } else { "" }),
            }),
            (Ok(_), Ok(t), Err(e), leaked) => checks.push(Check {
                name: "Leak: real traffic path", passed: false, blocking: true,
                detail: format!("IP path works but Tor circuit could not be verified: {e:#}; transparent={}{}", t.ip, if leaked == Some(true) { " — WARNING: matches pre-tunnel IP" } else { "" }),
            }),
            (_, _, Err(e), _) => checks.push(Check {
                name: "Leak: real traffic path", passed: false, blocking: true,
                detail: format!("Tor circuit check failed: {e:#}"),
            }),
            (Err(e), _, _, _) => checks.push(Check {
                name: "Leak: real traffic path", passed: false, blocking: true,
                detail: format!("SOCKS path failed: {e:#}"),
            }),
            (_, Err(e), _, _) => checks.push(Check {
                name: "Leak: real traffic path", passed: false, blocking: true,
                detail: format!("transparent path failed: {e:#}"),
            }),
        }
    } else {
        checks.push(Check {
            name: "Leak: real traffic path",
            passed: true,
            blocking: false,
            detail: "not run while tunnel is inactive — no external probe generated".into(),
        });
    }

    checks
}

pub fn all_passed(checks: &[Check]) -> bool {
    checks.iter().filter(|c| c.blocking).all(|c| c.passed)
}

#[allow(dead_code)]
pub fn passed_count(checks: &[Check]) -> usize {
    checks.iter().filter(|c| c.blocking && c.passed).count()
}

fn binary_check(name: &'static str, path: &str) -> Check {
    Check {
        name,
        passed: Path::new(path).is_file(),
        blocking: true,
        detail: if Path::new(path).is_file() {
            path.to_string()
        } else {
            format!("missing: {path}")
        },
    }
}

fn file_check(name: &'static str, path: &str) -> Check {
    binary_check(name, path)
}

fn dir_check(name: &'static str, path: &str) -> Check {
    Check {
        name,
        passed: Path::new(path).is_dir(),
        blocking: true,
        detail: if Path::new(path).is_dir() {
            path.to_string()
        } else {
            format!("missing: {path}")
        },
    }
}

fn command_check(name: &'static str, program: &str, args: &[&str]) -> Check {
    match Command::new(program).args(args).output() {
        Ok(output) if output.status.success() => Check {
            name,
            passed: true,
            blocking: true,
            detail: String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .unwrap_or("available")
                .trim()
                .to_string(),
        },
        Ok(output) => Check {
            name,
            passed: false,
            blocking: true,
            detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        },
        Err(e) => Check {
            name,
            passed: false,
            blocking: true,
            detail: e.to_string(),
        },
    }
}

fn process_check() -> Check {
    match Command::new("pgrep").args(["-x", "tor"]).output() {
        Ok(output) if output.status.success() => Check {
            name: "Tor process",
            passed: true,
            blocking: true,
            detail: String::from_utf8_lossy(&output.stdout).trim().replace('\n', ", "),
        },
        Ok(_) => Check {
            name: "Tor process",
            passed: false,
            blocking: true,
            detail: "tor process not found".into(),
        },
        Err(e) => Check {
            name: "Tor process",
            passed: false,
            blocking: true,
            detail: format!("pgrep unavailable: {e}"),
        },
    }
}

fn tcp_check(name: &'static str, port: u16) -> Check {
    let addr = format!("127.0.0.1:{port}");
    let result = addr
        .parse()
        .ok()
        .and_then(|socket| TcpStream::connect_timeout(&socket, Duration::from_millis(700)).ok());
    Check {
        name,
        passed: result.is_some(),
        blocking: true,
        detail: if result.is_some() {
            format!("127.0.0.1:{port} accepting TCP")
        } else {
            format!("127.0.0.1:{port} not accepting TCP")
        },
    }
}

fn dns_port_check() -> Check {
    let query = [
        0x54, 0x4a, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
        0x03, b'c', b'o', b'm', 0x00,
        0x00, 0x01, 0x00, 0x01,
    ];
    let socket = match UdpSocket::bind("127.0.0.1:0") {
        Ok(s) => s,
        Err(e) => return Check { name: "DNSPort :5353", passed: false, blocking: true, detail: format!("UDP test socket failed: {e}") },
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(900)));
    if socket.send_to(&query, ("127.0.0.1", DNS_PORT)).is_err() {
        return Check { name: "DNSPort :5353", passed: false, blocking: true, detail: "DNS query could not be sent".into() };
    }
    let mut response = [0u8; 4096];
    match socket.recv_from(&mut response) {
        Ok((len, _)) if len >= 12 && response[0] == 0x54 && response[1] == 0x4a => Check {
            name: "DNSPort :5353", passed: true, blocking: true,
            detail: format!("real UDP DNS query answered on 127.0.0.1:{DNS_PORT}"),
        },
        Ok((len, _)) => Check {
            name: "DNSPort :5353", passed: false, blocking: true,
            detail: format!("received {len} bytes but not a valid response to the health query"),
        },
        Err(e) => Check { name: "DNSPort :5353", passed: false, blocking: true, detail: format!("UDP DNS query failed: {e}") },
    }
}

fn control_auth_check() -> Check {
    match crate::control::ControlClient::connect() {
        Ok(_) => Check {
            name: "Tor ControlPort",
            passed: true,
            blocking: true,
            detail: format!("cookie authentication succeeded on 127.0.0.1:{CONTROL_PORT}"),
        },
        Err(e) => Check {
            name: "Tor ControlPort",
            passed: false,
            blocking: true,
            detail: format!("{e:#}"),
        },
    }
}
