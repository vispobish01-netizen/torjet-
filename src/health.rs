//! Unified Health + Real Leak & Exposure Auditor.
//!
//! Replaces the old dummy port scanner with real kernel/socket/DNS leak checks
//! and parallelized Tor path verification.

use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::paths::{
    has_nft, CONFIG_DIR, CONFIG_TOML_PATH, CONTROL_PORT, DATA_DIR, DNS_PORT, SOCKS_PORT,
    TORRC_PATH, TOR_USER, TRANS_PORT,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub passed: bool,
    pub blocking: bool,
    pub detail: String,
}

/// Full live health + leak audit snapshot, reading ground truth straight from
/// the kernel, `/proc/net/*`, filesystem, and Tor ControlPort.
pub fn run(before_ip: Option<&str>) -> Vec<Check> {
    let mut checks = Vec::new();

    // 1. Runtime & dependencies
    checks.push(binary_check("Tor binary", crate::paths::find_tor_bin()));
    checks.push(if Path::new(CONFIG_TOML_PATH).exists() {
        file_check("Torjet config", CONFIG_TOML_PATH)
    } else {
        file_check("Legacy torrc", TORRC_PATH)
    });
    checks.push(dir_check("Tor data directory", DATA_DIR));
    checks.push(config_dir_security_check());

    if has_nft() {
        checks.push(command_check("nftables (nft)", crate::paths::find_nft_bin(), &["--version"]));
    } else {
        checks.push(command_check("iptables", "iptables", &["--version"]));
        checks.push(command_check("ip6tables", "ip6tables", &["--version"]));
    }
    checks.push(command_check("curl", "curl", &["--version"]));
    checks.push(command_check("ss", "ss", &["--version"]));

    // 2. Tor daemon + ControlPort + listeners
    let proc_chk = process_check();
    let tor_alive = proc_chk.passed;
    checks.push(proc_chk);

    let mut ctrl_client = crate::control::ControlClient::connect();
    checks.push(tcp_check("SOCKS :9050", SOCKS_PORT));
    checks.push(tcp_listen_localhost_only_check("TransPort :9040", TRANS_PORT));
    checks.push(dns_port_check(tor_alive));
    checks.push(tcp_listen_localhost_only_check("Control :9051", CONTROL_PORT));
    checks.push(control_auth_check(&ctrl_client));

    // 3. Kernel firewall & leak containment
    let status = crate::network::current_status();
    let tunnel_or_lockdown = status.tunnel_chain_active || status.mode == "lockdown";

    checks.push(Check {
        name: "Leak: transparent redirect".into(),
        passed: status.tunnel_chain_active,
        blocking: status.tunnel_chain_active,
        detail: if status.tunnel_chain_active {
            format!(
                "{} active · {} redirected packets",
                status.backend, status.tunnel_packet_count
            )
        } else {
            format!("redirect inactive (mode: {})", status.mode)
        },
    });

    checks.push(Check {
        name: "Leak: egress & proto guard".into(),
        passed: status.egress_guard_active && status.protoblock_active,
        blocking: tunnel_or_lockdown,
        detail: if status.egress_guard_active && status.protoblock_active {
            "non-Tor TCP/UDP/ICMP & unredirected .onion blocked".into()
        } else {
            "fail-closed egress guard is not active".into()
        },
    });

    checks.push(Check {
        name: "Leak: FORWARD chain".into(),
        passed: status.forward_blocked,
        blocking: tunnel_or_lockdown,
        detail: if status.forward_blocked {
            "forwarded traffic (Docker/VM/hotspot) blocked".into()
        } else {
            "FORWARD chain is not restricted by torjet".into()
        },
    });

    checks.push(Check {
        name: "Leak: IPv6 block".into(),
        passed: status.ipv6_blocked,
        blocking: tunnel_or_lockdown,
        detail: if status.ipv6_blocked {
            "IPv6 egress blocked (loopback ::1 preserved)".into()
        } else {
            "IPv6 egress block is not active".into()
        },
    });

    // 4. DNS containment + systemd-resolved + nsswitch
    let dns_ok = crate::dns::is_self_contained();
    let stale_resolved = !status.tunnel_chain_active && crate::dns::has_stale_resolved_loopback();
    checks.push(Check {
        name: "Leak: DNS containment".into(),
        passed: if status.tunnel_chain_active {
            dns_ok
        } else {
            !stale_resolved
        },
        blocking: status.tunnel_chain_active || stale_resolved,
        detail: if stale_resolved {
            "stale loopback left in systemd-resolved Global DNS — run 'sudo torjet recover'".into()
        } else if dns_ok {
            "resolv.conf routed to torjet local resolver".into()
        } else if status.tunnel_chain_active {
            "DNS port 53 redirected at kernel level (resolv.conf non-local)".into()
        } else {
            "system default resolver active (tunnel inactive)".into()
        },
    });

    if crate::dns::nsswitch_prefers_resolve() {
        checks.push(Check {
            name: "Audit: nsswitch resolve".into(),
            passed: true,
            blocking: false,
            detail: "nss-resolve precedes dns; use SOCKS5 (9050) for browser/app `.onion` names".into(),
        });
    }

    // 5. Real /proc/net/* active socket audit
    checks.push(proc_net_socket_audit(status.tunnel_chain_active || status.mode == "lockdown"));

    // 6. Parallelized live external path verification (only when tunnel is active)
    if status.tunnel_chain_active {
        let (socks, trans, tor_chk, circuit, exit_ips) = std::thread::scope(|s| {
            let h_socks = s.spawn(crate::ipcheck::lookup_via_tor);
            let h_trans = s.spawn(crate::ipcheck::lookup_via_transparent_tunnel);
            let h_chk = s.spawn(|| {
                crate::ipcheck::query_tor_check_endpoint(true, Duration::from_secs(8))
            });
            let circuit = match ctrl_client.as_mut() {
                Ok(c) => c.get_circuit_route(),
                Err(e) => Err(anyhow::anyhow!("{e:#}")),
            };
            let exit_ips = match ctrl_client.as_mut() {
                Ok(c) => c.get_built_exit_ips(),
                Err(_) => Vec::new(),
            };
            (
                h_socks.join().unwrap_or_else(|_| Err(anyhow::anyhow!("socks thread panicked"))),
                h_trans.join().unwrap_or_else(|_| Err(anyhow::anyhow!("trans thread panicked"))),
                h_chk.join().unwrap_or_else(|_| Err(anyhow::anyhow!("torcheck thread panicked"))),
                circuit,
                exit_ips,
            )
        });

        let leaked: Option<bool> = match (&trans, &tor_chk, before_ip) {
            (_, Ok((_, is_tor)), _) => Some(!*is_tor),
            (Ok(t), Err(_), _) if exit_ips.iter().any(|e| e == &t.ip) => Some(false),
            (Ok(t), Err(_), Some(b)) => Some(t.ip == b),
            _ => None,
        };

        match (socks, trans, circuit, leaked) {
            (Ok(s), Ok(t), Ok(Some(route)), Some(false)) => checks.push(Check {
                name: "Leak: real traffic path".into(),
                passed: true,
                blocking: true,
                detail: format!(
                    "transparent={} · SOCKS={} · circuit BUILT · {}",
                    t.ip, s.ip, route
                ),
            }),
            (Ok(s), Ok(t), Ok(Some(route)), None) => checks.push(Check {
                name: "Leak: real traffic path".into(),
                passed: status.egress_guard_active && status.ipv6_blocked,
                blocking: true,
                detail: format!(
                    "transparent={} · SOCKS={} · circuit BUILT · {} (no baseline/consensus match)",
                    t.ip, s.ip, route
                ),
            }),
            (Ok(s), Ok(t), Ok(Some(route)), Some(true)) => checks.push(Check {
                name: "Leak: real traffic path".into(),
                passed: false,
                blocking: true,
                detail: format!(
                    "LEAK: transparent path returned non-Tor IP ({})! SOCKS={} · {}",
                    t.ip, s.ip, route
                ),
            }),
            (Ok(s), Ok(t), Ok(None), _) => checks.push(Check {
                name: "Leak: real traffic path".into(),
                passed: false,
                blocking: true,
                detail: format!("no BUILT circuit yet (transparent={} SOCKS={})", t.ip, s.ip),
            }),
            (_, _, Err(e), _) => checks.push(Check {
                name: "Leak: real traffic path".into(),
                passed: false,
                blocking: true,
                detail: format!("Tor circuit check failed: {e:#}"),
            }),
            (Err(e), _, _, _) => checks.push(Check {
                name: "Leak: real traffic path".into(),
                passed: false,
                blocking: true,
                detail: format!("SOCKS path failed: {e:#}"),
            }),
            (_, Err(e), _, _) => checks.push(Check {
                name: "Leak: real traffic path".into(),
                passed: false,
                blocking: true,
                detail: format!("transparent path failed: {e:#}"),
            }),
        }
    } else {
        checks.push(Check {
            name: "Leak: real traffic path".into(),
            passed: true,
            blocking: false,
            detail: "not run while tunnel is inactive — zero external probes sent".into(),
        });
    }

    checks
}

pub fn all_passed(checks: &[Check]) -> bool {
    checks.iter().filter(|c| c.blocking).all(|c| c.passed)
}

fn config_dir_security_check() -> Check {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::metadata(CONFIG_DIR) {
            let uid = meta.uid();
            if uid != 0 {
                return Check {
                    name: "Audit: config dir owner".into(),
                    passed: false,
                    blocking: false,
                    detail: format!(
                        "{CONFIG_DIR} is owned by uid {uid} instead of root (run `sudo bash install.sh` or restart daemon)"
                    ),
                };
            }
            return Check {
                name: "Audit: config dir owner".into(),
                passed: true,
                blocking: false,
                detail: format!("{CONFIG_DIR} owned by root (sandbox-safe)"),
            };
        }
    }
    Check {
        name: "Audit: config dir owner".into(),
        passed: false,
        blocking: false,
        detail: format!("{CONFIG_DIR} missing"),
    }
}

/// Scans `/proc/net/tcp` and `/proc/net/tcp6` for ESTABLISHED public sockets not
/// owned by `torjet-tor` while the tunnel/lockdown is active.
fn proc_net_socket_audit(tunnel_or_lockdown: bool) -> Check {
    let tor_u = crate::process::tor_user_ids().map(|(u, _)| u).ok();
    let mut public_non_tor_v4 = 0usize;
    let mut public_non_tor_v6 = 0usize;

    if let Ok(tcp) = fs::read_to_string("/proc/net/tcp") {
        for line in tcp.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 8 || cols[3] != "01" {
                continue;
            }
            let Ok(uid) = cols[7].parse::<u32>() else { continue };
            if Some(uid) == tor_u {
                continue;
            }
            if let Some((ip, _)) = crate::network::parse_proc_addr_v4(cols[2]) {
                if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() && !is_private_v4(ip) {
                    public_non_tor_v4 += 1;
                }
            }
        }
    }

    if let Ok(tcp6) = fs::read_to_string("/proc/net/tcp6") {
        for line in tcp6.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 8 || cols[3] != "01" {
                continue;
            }
            let Ok(uid) = cols[7].parse::<u32>() else { continue };
            if Some(uid) == tor_u {
                continue;
            }
            if let Some(ip) = parse_proc_ip_v6(cols[2]) {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    public_non_tor_v6 += 1;
                }
            }
        }
    }

    let total = public_non_tor_v4 + public_non_tor_v6;
    if !tunnel_or_lockdown {
        return Check {
            name: "Audit: live sockets".into(),
            passed: true,
            blocking: false,
            detail: format!("{total} active non-Tor public TCP socket(s) (normal while disconnected)"),
        };
    }

    Check {
        name: "Audit: live sockets".into(),
        passed: total == 0,
        blocking: false,
        detail: if total == 0 {
            "0 non-Tor public TCP sockets in /proc/net/tcp{,6}".into()
        } else {
            format!(
                "{public_non_tor_v4} IPv4 + {public_non_tor_v6} IPv6 non-Tor public socket(s) present (may be bypassed or pre-existing)"
            )
        },
    }
}

fn parse_proc_ip_v6(hex_addr: &str) -> Option<Ipv6Addr> {
    let (ip_hex, _) = hex_addr.split_once(':')?;
    if ip_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    Some(Ipv6Addr::from(bytes))
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || o[0] >= 224
}

fn binary_check(name: &str, path: &str) -> Check {
    Check {
        name: name.into(),
        passed: Path::new(path).is_file(),
        blocking: true,
        detail: if Path::new(path).is_file() {
            path.to_string()
        } else {
            format!("missing: {path}")
        },
    }
}

fn file_check(name: &str, path: &str) -> Check {
    binary_check(name, path)
}

fn dir_check(name: &str, path: &str) -> Check {
    Check {
        name: name.into(),
        passed: Path::new(path).is_dir(),
        blocking: true,
        detail: if Path::new(path).is_dir() {
            path.to_string()
        } else {
            format!("missing: {path}")
        },
    }
}

fn command_check(name: &str, program: &str, args: &[&str]) -> Check {
    match Command::new(program).args(args).output() {
        Ok(output) if output.status.success() => Check {
            name: name.into(),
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
            name: name.into(),
            passed: false,
            blocking: true,
            detail: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        },
        Err(e) => Check {
            name: name.into(),
            passed: false,
            blocking: true,
            detail: e.to_string(),
        },
    }
}

fn process_check() -> Check {
    match Command::new("pgrep").args(["-u", TOR_USER, "-x", "tor"]).output() {
        Ok(output) if output.status.success() => Check {
            name: "Tor process".into(),
            passed: true,
            blocking: true,
            detail: String::from_utf8_lossy(&output.stdout).trim().replace('\n', ", "),
        },
        Ok(_) => Check {
            name: "Tor process".into(),
            passed: false,
            blocking: true,
            detail: format!("tor process ({TOR_USER}) not found"),
        },
        Err(e) => Check {
            name: "Tor process".into(),
            passed: false,
            blocking: true,
            detail: format!("pgrep unavailable: {e}"),
        },
    }
}

fn tcp_listen_localhost_only_check(name: &str, port: u16) -> Check {
    let port_hex = format!(":{port:04X}");
    if let Ok(proc_tcp) = fs::read_to_string("/proc/net/tcp") {
        let mut localhost = false;
        let mut wildcard = false;
        for line in proc_tcp.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 || cols[3] != "0A" {
                continue;
            }
            if cols[1].ends_with(&port_hex) {
                if cols[1].starts_with("0100007F:") {
                    localhost = true;
                } else if cols[1].starts_with("00000000:") {
                    wildcard = true;
                }
            }
        }
        return Check {
            name: name.into(),
            passed: localhost && !wildcard,
            blocking: true,
            detail: if wildcard {
                format!("EXPOSED on 0.0.0.0:{port} — should bind 127.0.0.1 only!")
            } else if localhost {
                format!("127.0.0.1:{port} listening (localhost only)")
            } else {
                format!("127.0.0.1:{port} not listening")
            },
        };
    }
    tcp_check(name, port)
}

fn tcp_check(name: &str, port: u16) -> Check {
    let addr = format!("127.0.0.1:{port}");
    let result = addr
        .parse()
        .ok()
        .and_then(|socket| TcpStream::connect_timeout(&socket, Duration::from_millis(700)).ok());
    Check {
        name: name.into(),
        passed: result.is_some(),
        blocking: true,
        detail: if result.is_some() {
            format!("127.0.0.1:{port} accepting TCP")
        } else {
            format!("127.0.0.1:{port} not accepting TCP")
        },
    }
}

fn dns_port_check(tor_alive: bool) -> Check {
    let query = [
        0x54, 0x4a, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00,
        0x00, 0x01, 0x00, 0x01,
    ];
    let Ok(socket) = UdpSocket::bind("127.0.0.1:0") else {
        return Check {
            name: "DNSPort :5353".into(),
            passed: false,
            blocking: true,
            detail: "UDP test socket failed".into(),
        };
    };
    let timeout = if tor_alive {
        Duration::from_secs(5)
    } else {
        Duration::from_millis(500)
    };
    let _ = socket.set_read_timeout(Some(timeout));
    if socket.send_to(&query, ("127.0.0.1", DNS_PORT)).is_err() {
        return Check {
            name: "DNSPort :5353".into(),
            passed: false,
            blocking: true,
            detail: "DNS query could not be sent".into(),
        };
    }
    let mut response = [0u8; 4096];
    match socket.recv_from(&mut response) {
        Ok((len, _)) if len >= 12 && response[0] == 0x54 && response[1] == 0x4a => Check {
            name: "DNSPort :5353".into(),
            passed: true,
            blocking: true,
            detail: format!("real UDP DNS query answered on 127.0.0.1:{DNS_PORT}"),
        },
        Ok((len, _)) => Check {
            name: "DNSPort :5353".into(),
            passed: false,
            blocking: true,
            detail: format!("received {len} bytes (invalid DNS response)"),
        },
        Err(e) => Check {
            name: "DNSPort :5353".into(),
            passed: false,
            blocking: true,
            detail: format!("UDP DNS query failed: {e}"),
        },
    }
}

fn control_auth_check(conn: &anyhow::Result<crate::control::ControlClient>) -> Check {
    match conn {
        Ok(_) => Check {
            name: "Tor ControlPort".into(),
            passed: true,
            blocking: true,
            detail: format!("cookie authentication succeeded on 127.0.0.1:{CONTROL_PORT}"),
        },
        Err(e) => Check {
            name: "Tor ControlPort".into(),
            passed: false,
            blocking: true,
            detail: format!("{e:#}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proc_ip_v4() {
        assert_eq!(
            crate::network::parse_proc_addr_v4("0100007F:1F90").map(|(ip, _)| ip),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
    }

    #[test]
    fn test_is_private_v4() {
        assert!(is_private_v4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_private_v4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_private_v4(Ipv4Addr::new(8, 8, 8, 8)));
    }
}
