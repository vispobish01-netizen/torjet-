//! Central filesystem / user constants shared across the whole crate.

pub const TOR_BIN: &str = "/opt/torjet/tor";
pub const LYREBIRD_BIN: &str = "/opt/torjet/lyrebird";

/// Dynamically locates the active Tor binary, prioritizing /opt/torjet/tor
/// and falling back to standard Linux distribution locations.
pub fn find_tor_bin() -> &'static str {
    for candidate in &["/opt/torjet/tor", "/usr/bin/tor", "/usr/local/bin/tor"] {
        if std::path::Path::new(candidate).exists() {
            return candidate;
        }
    }
    TOR_BIN
}

/// Dynamically locates the active pluggable transport plugin (lyrebird/obfs4proxy).
pub fn find_lyrebird_bin() -> &'static str {
    for candidate in &["/opt/torjet/lyrebird", "/usr/bin/lyrebird", "/usr/bin/obfs4proxy"] {
        if std::path::Path::new(candidate).exists() {
            return candidate;
        }
    }
    LYREBIRD_BIN
}

/// Where install.sh puts the torjet binary.
pub const BIN_PATH: &str = "/usr/local/bin/torjet";

pub const CONFIG_DIR: &str = "/etc/torjet";
pub const TORRC_PATH: &str = "/etc/torjet/torrc";
#[allow(dead_code)]
pub const PROFILES_DIR: &str = "/etc/torjet/profiles";

pub const DATA_DIR: &str = "/var/lib/torjet";
pub const RUN_DIR: &str = "/run/torjet";
#[allow(dead_code)]
pub const PID_FILE: &str = "/run/torjet/tor.pid";
#[allow(dead_code)]
pub const LOG_FILE: &str = "/var/log/torjet/tor.log";
pub const LOG_DIR: &str = "/var/log/torjet";

#[allow(dead_code)]
pub const STATE_FILE: &str = "/run/torjet/state.json";

/// Dedicated, shell-less system user that Tor itself runs as. Only this
/// UID is exempted from the transparent-redirect iptables rules, which is
/// what lets us leave root (and everything else) forced through the tunnel
/// instead of bypassing it.
pub const TOR_USER: &str = "torjet-tor";

pub const SOCKS_PORT: u16 = 9050;
pub const TRANS_PORT: u16 = 9040;
pub const DNS_PORT: u16 = 5353;
pub const CONTROL_PORT: u16 = 9051;

pub const VIRTUAL_ADDR_NET: &str = "10.192.0.0/10";
