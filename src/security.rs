//! Torjet Security Lab: passive/low-impact discovery for systems the operator controls.
//! Only localhost and RFC1918/link-local/private IPv4 targets are accepted.
use anyhow::{bail, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Finding {
    pub port: u16,
    pub service: &'static str,
    pub state: &'static str,
    pub latency_ms: u128,
}

pub fn validate_target(s: &str) -> Result<IpAddr> {
    let trimmed = s.trim();
    let ip: IpAddr = if trimmed.eq_ignore_ascii_case("localhost") {
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
    } else {
        trimmed.parse().map_err(|_| anyhow::anyhow!("target must be a literal IP address or 'localhost'"))?
    };
    match ip {
        IpAddr::V4(v4) if is_allowed(v4) => Ok(ip),
        _ => bail!("target is outside the authorized local/lab scope (use localhost, RFC1918, link-local, or 100.64.0.0/10 IPv4)"),
    }
}

fn is_allowed(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback() || ip.is_link_local()
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1])) // RFC 6598 Shared Address Space / Tailscale / CGNAT
}

/// A raw, well-formed DNS query for the root ("."), A record, class IN,
/// with an arbitrary transaction ID. Used only to probe whether
/// something on UDP/53 answers at all.
const DNS_PROBE_QUERY: [u8; 17] = [
    0x12, 0x34, // transaction ID
    0x01, 0x00, // flags: standard query, recursion desired
    0x00, 0x01, // QDCOUNT = 1
    0x00, 0x00, // ANCOUNT = 0
    0x00, 0x00, // NSCOUNT = 0
    0x00, 0x00, // ARCOUNT = 0
    0x00,       // root name (empty label)
    0x00, 0x01, // QTYPE = A
    0x00, 0x01, // QCLASS = IN
];

/// TCP connect() can only ever tell you about TCP services. DNS is
/// overwhelmingly UDP, and torjet's own self-contained forwarder
/// (dns.rs) explicitly documents running in a UDP-only degraded mode
/// when its TCP listener fails to bind ("Non-fatal: UDP alone handles
/// nearly everything") — a state the TCP-only port list below cannot
/// distinguish from DNS actually being down. Since UDP has no
/// handshake, the only way to know if something is listening is to
/// send a real, minimal query and see if anything answers within the
/// timeout.
fn udp_dns_open(ip: IpAddr, timeout: Duration) -> Option<u128> {
    let socket = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.connect((ip, 53)).ok()?;
    let start = Instant::now();
    socket.send(&DNS_PROBE_QUERY).ok()?;
    let mut buf = [0u8; 512];
    socket.recv(&mut buf).ok()?;
    Some(start.elapsed().as_millis())
}

pub fn scan(target: &str, timeout: Duration) -> Result<Vec<Finding>> {
    let ip = validate_target(target)?;
    // Conservative common-service set; explicit, bounded, TCP connect only.
    const PORTS: &[(u16, &str)] = &[
        (21, "FTP"), (22, "SSH"), (23, "TELNET"), (25, "SMTP"), (53, "DNS-TCP"),
        (80, "HTTP"), (110, "POP3"), (139, "NETBIOS"), (143, "IMAP"),
        (443, "HTTPS"), (445, "SMB"), (587, "SMTP"), (631, "IPP"),
        (993, "IMAPS"), (995, "POP3S"), (3000, "HTTP-alt"), (5000, "HTTP-alt"),
        (8000, "HTTP-alt"), (8080, "HTTP-alt"), (8443, "HTTPS-alt"),
    ];
    let mut out: Vec<Finding> = std::thread::scope(|s| {
        let handles: Vec<_> = PORTS
            .iter()
            .map(|&(port, service)| {
                s.spawn(move || {
                    let addr = SocketAddr::new(ip, port);
                    let start = Instant::now();
                    if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                        Some(Finding {
                            port,
                            service,
                            state: "OPEN",
                            latency_ms: start.elapsed().as_millis(),
                        })
                    } else {
                        None
                    }
                })
            })
            .collect();

        handles.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
    });

    // Separate UDP probe for DNS — see udp_dns_open() for why a TCP
    // miss on port 53 must never be read as "DNS is down".
    if let Some(latency_ms) = udp_dns_open(ip, timeout) {
        out.push(Finding { port: 53, service: "DNS-UDP", state: "OPEN", latency_ms });
    }

    out.sort_by_key(|f| f.port);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_target_allowed() {
        assert!(validate_target("127.0.0.1").is_ok());
        assert!(validate_target("localhost").is_ok());
        assert!(validate_target("LOCALHOST").is_ok());
        assert!(validate_target("192.168.1.1").is_ok());
        assert!(validate_target("10.0.0.1").is_ok());
        assert!(validate_target("172.20.0.1").is_ok());
        assert!(validate_target("169.254.1.1").is_ok());
        assert!(validate_target("100.64.0.1").is_ok());
        assert!(validate_target("100.127.255.254").is_ok());
    }

    #[test]
    fn test_validate_target_disallowed() {
        assert!(validate_target("8.8.8.8").is_err());
        assert!(validate_target("1.1.1.1").is_err());
        assert!(validate_target("example.com").is_err());
        assert!(validate_target("").is_err());
        assert!(validate_target("100.128.0.1").is_err());
    }
}