use anyhow::{Context, Result};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::sync::mpsc;
use std::time::Duration;
use std::path::Path;

use crate::paths::DNS_PORT;

const RESOLV_CONF: &str = "/etc/resolv.conf";
const RESOLV_CONF_BACKUP: &str = "/run/torjet/resolv.conf.bak";
const WORKER_THREADS: usize = 8; // Fixed number of workers to prevent CPU overhead

pub struct DnsForwarder {
    stop: Arc<AtomicBool>,
}

impl DnsForwarder {
    pub fn start() -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let udp_stop = stop.clone();

        // BUG FIX: bind BOTH sockets before spawning a single thread. This
        // used to bind UDP, spawn the worker pool + listener thread, and
        // only then try the TCP bind — so if the TCP bind failed, `?`
        // returned early with the UDP listener/workers already running and
        // no `DnsForwarder` value to ever drop (and set `stop`), leaking
        // them and holding UDP 127.0.0.1:53 for the rest of the process.
        // Every later enable attempt then failed with "address in use".
        let (udp_socket, tcp_listener) = bind_dns_sockets()?;
        udp_socket.set_read_timeout(Some(Duration::from_millis(500)))?;

        let inbound = Arc::new(udp_socket);
        let (tx, rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>();
        let shared_rx = Arc::new(Mutex::new(rx));

        // Initialize Worker Pool with persistent upstream sockets
        for _ in 0..WORKER_THREADS {
            let rx_clone = Arc::clone(&shared_rx);
            let reply_socket = Arc::clone(&inbound);
            std::thread::spawn(move || {
                let mut upstream_socket = UdpSocket::bind("127.0.0.1:0").ok();
                if let Some(ref s) = upstream_socket {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
                    let _ = s.connect(("127.0.0.1", DNS_PORT));
                }

                loop {
                    let task = {
                        let lock = rx_clone.lock().unwrap();
                        lock.recv()
                    };

                    match task {
                        Ok((query, client)) => {
                            if upstream_socket.is_none() {
                                upstream_socket = UdpSocket::bind("127.0.0.1:0").ok();
                                if let Some(ref s) = upstream_socket {
                                    let _ = s.set_read_timeout(Some(Duration::from_secs(4)));
                                    let _ = s.connect(("127.0.0.1", DNS_PORT));
                                }
                            }

                            let mut handled = false;
                            if let Some(ref upstream) = upstream_socket {
                                if upstream.send(&query).is_ok() {
                                    let mut resp = [0u8; 4096];
                                    if let Ok(resp_len) = upstream.recv(&mut resp) {
                                        let _ = reply_socket.send_to(&resp[..resp_len], client);
                                        handled = true;
                                    } else {
                                        upstream_socket = None;
                                    }
                                } else {
                                    upstream_socket = None;
                                }
                            }
                            if !handled {
                                send_servfail(&reply_socket, &query, client);
                            }
                        }
                        Err(_) => break, // Channel is closed
                    }
                }
            });
        }

        let inbound_listener = Arc::clone(&inbound);
        std::thread::spawn(move || run_udp_listener(inbound_listener, tx, udp_stop));

        // BUG FIX: resolv.conf is pointed at 127.0.0.1 with no explicit
        // port, which for a system resolver means port 53 for BOTH UDP
        // and TCP. glibc/systemd-resolved fall back to TCP on a
        // truncated (TC-bit) UDP response — large records, DNSSEC,
        // some zone data — and this forwarder previously only ever
        // bound the UDP side. A TCP fallback attempt hit a closed port
        // and failed outright, silently breaking exactly the queries
        // UDP can't carry, even though the tunnel otherwise looked
        // healthy. Bind a TCP listener on the same port too, forwarding
        // to Tor's DNSPort over TCP (Tor's DNSPort answers TCP queries
        // as well as UDP ones), so the self-contained resolver is
        // actually self-contained for both transports again.
        tcp_listener.set_nonblocking(true).context("setting TCP DNS listener non-blocking")?;
        let tcp_stop = stop.clone();
        std::thread::spawn(move || run_tcp_listener(tcp_listener, tcp_stop));

        Ok(Self { stop })
    }
}

/// Bind UDP+TCP 127.0.0.1:53 together. A previous forwarder's sockets are
/// only released once its threads notice `stop` (up to ~0.5s), so a quick
/// disable -> enable used to fail with "address already in use"; retry
/// briefly instead of failing the whole tunnel enable.
fn bind_dns_sockets() -> Result<(UdpSocket, TcpListener)> {
    let mut last_err = String::new();
    for _ in 0..20 {
        let udp = UdpSocket::bind("127.0.0.1:53");
        let tcp = TcpListener::bind("127.0.0.1:53");
        match (udp, tcp) {
            (Ok(u), Ok(t)) => return Ok((u, t)),
            (u, t) => {
                last_err = match (u.err(), t.err()) {
                    (Some(e), _) => format!("UDP 127.0.0.1:53: {e}"),
                    (_, Some(e)) => format!("TCP 127.0.0.1:53: {e}"),
                    _ => unreachable!(),
                };
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    anyhow::bail!("binding {last_err} (is another DNS service using port 53?)")
}

/// Accept loop for TCP DNS. Each connection is short-lived (one query,
/// one reply) so a plain thread-per-connection is fine — TCP DNS is the
/// rare fallback path, never the common case.
fn run_tcp_listener(listener: TcpListener, stop: Arc<AtomicBool>) {
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match listener.accept() {
            Ok((stream, _addr)) => {
                std::thread::spawn(move || handle_tcp_dns_conn(stream));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// RFC 1035 §4.2.2: TCP DNS messages are prefixed with a 2-byte
/// big-endian length. Read one query, forward it to Tor's DNSPort over
/// TCP, and relay the (also length-prefixed) response back.
fn handle_tcp_dns_conn(mut client: std::net::TcpStream) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(4)));

    let mut len_buf = [0u8; 2];
    if client.read_exact(&mut len_buf).is_err() {
        return;
    }
    let qlen = u16::from_be_bytes(len_buf) as usize;
    if qlen == 0 || qlen > 65535 {
        return;
    }
    let mut query = vec![0u8; qlen];
    if client.read_exact(&mut query).is_err() {
        return;
    }

    let Ok(mut upstream) = std::net::TcpStream::connect(("127.0.0.1", DNS_PORT)) else {
        return;
    };
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(4)));

    if upstream.write_all(&len_buf).is_err() || upstream.write_all(&query).is_err() {
        return;
    }

    let mut resp_len_buf = [0u8; 2];
    if upstream.read_exact(&mut resp_len_buf).is_err() {
        return;
    }
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if resp_len == 0 || resp_len > 65535 {
        return;
    }
    let mut resp = vec![0u8; resp_len];
    if upstream.read_exact(&mut resp).is_err() {
        return;
    }

    let _ = client.write_all(&resp_len_buf);
    let _ = client.write_all(&resp);
}

impl Drop for DnsForwarder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}


fn build_servfail_packet(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 { return None; }
    // Parse the Question section length to properly truncate any OPT/EDNS records
    let mut idx = 12;
    let mut valid_q = false;
    while idx < query.len() {
        let len = query[idx] as usize;
        if len == 0 {
            // Null terminator for QNAME
            if idx + 1 + 4 <= query.len() {
                idx += 1 + 4; // Skip null byte + QTYPE (2) + QCLASS (2)
                valid_q = true;
            }
            break;
        } else if len > 63 || idx + 1 + len > query.len() {
            break;
        }
        idx += 1 + len;
    }

    let end = if valid_q { idx } else { query.len().min(12) };
    let mut resp = query[..end].to_vec();
    resp[2] |= 0x80; // QR = 1 (response)
    resp[3] = (resp[3] & 0xF0) | 0x02; // RCODE = 2 (SERVFAIL)
    if !valid_q {
        resp[4] = 0; // QDCOUNT = 0
        resp[5] = 0;
    }
    for i in 6..12 { resp[i] = 0; } // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
    Some(resp)
}

fn send_servfail(reply_socket: &UdpSocket, query: &[u8], client: SocketAddr) {
    if let Some(resp) = build_servfail_packet(query) {
        let _ = reply_socket.send_to(&resp, client);
    }
}

fn run_udp_listener(inbound: Arc<UdpSocket>, tx: mpsc::Sender<(Vec<u8>, SocketAddr)>, stop: Arc<AtomicBool>) {
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::SeqCst) {
        if let Ok((len, client)) = inbound.recv_from(&mut buf) {
            let _ = tx.send((buf[..len].to_vec(), client));
        }
    }
}

pub fn is_self_contained() -> bool {
    fs::read_to_string(RESOLV_CONF)
        .map(|c| c.lines().any(|l| l.trim() == "nameserver 127.0.0.1"))
        .unwrap_or(false)
}

pub fn override_resolv_conf() -> Result<()> {
    fs::create_dir_all("/run/torjet").ok();
    if !Path::new(&RESOLV_CONF_BACKUP).exists() {
        if let Ok(meta) = fs::symlink_metadata(RESOLV_CONF) {
            if meta.file_type().is_symlink() {
                let target = fs::read_link(RESOLV_CONF)?;
                fs::write(RESOLV_CONF_BACKUP, format!("symlink:{}", target.display()))?;
            } else {
                let content = fs::read_to_string(RESOLV_CONF).unwrap_or_default();
                // Avoid backing up a stale file that is already 127.0.0.1
                if !content.lines().all(|l| l.trim().is_empty() || l.trim() == "nameserver 127.0.0.1") {
                    fs::write(RESOLV_CONF_BACKUP, format!("file:{content}"))?;
                }
            }
        }
    }
    fs::remove_file(RESOLV_CONF).ok();
    fs::write(RESOLV_CONF, "nameserver 127.0.0.1\n").context("writing /etc/resolv.conf")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(RESOLV_CONF, fs::Permissions::from_mode(0o644));
    }
    Ok(())
}

pub fn restore_resolv_conf() {
    let Ok(backup) = fs::read_to_string(RESOLV_CONF_BACKUP) else { return; };
    let _ = fs::remove_file(RESOLV_CONF);
    if let Some(target) = backup.strip_prefix("symlink:") {
        let _ = std::os::unix::fs::symlink(target, RESOLV_CONF);
    } else if let Some(content) = backup.strip_prefix("file:") {
        let _ = fs::write(RESOLV_CONF, content);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(RESOLV_CONF, fs::Permissions::from_mode(0o644));
        }
    }
    let _ = fs::remove_file(RESOLV_CONF_BACKUP);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_servfail_packet() {
        // Simple query for example.com with QDCOUNT=1
        let query = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x01, // ARCOUNT=1 (e.g. EDNS0)
            // QNAME: 7example3com0
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x01, // QTYPE A
            0x00, 0x01, // QCLASS IN
            // Trailing OPT record
            0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let resp = build_servfail_packet(&query).expect("packet built");
        // QR bit set (0x80)
        assert_eq!(resp[2] & 0x80, 0x80);
        // RCODE is SERVFAIL (0x02)
        assert_eq!(resp[3] & 0x0F, 0x02);
        // ANCOUNT, NSCOUNT, ARCOUNT are 0
        assert_eq!(&resp[6..12], &[0, 0, 0, 0, 0, 0]);
        // Truncated past Question section, so length is header(12) + QNAME(13) + QTYPE(2) + QCLASS(2) = 29
        assert_eq!(resp.len(), 29);
    }
}