//! Central filesystem, port, cgroup, and user constants shared across the crate.

use std::path::Path;

pub const TOR_BIN: &str = "/opt/torjet/tor";

/// Dynamically locates the active Tor binary, prioritizing `/opt/torjet/tor`
/// and falling back to standard Linux distribution locations.
pub fn find_tor_bin() -> &'static str {
    for candidate in &["/opt/torjet/tor", "/usr/bin/tor", "/usr/local/bin/tor"] {
        if Path::new(candidate).exists() {
            return candidate;
        }
    }
    TOR_BIN
}

/// Dynamically locates the pluggable transport binary matching a specific transport type.
pub fn find_transport_bin(transport: &str) -> Option<&'static str> {
    match transport.to_ascii_lowercase().as_str() {
        "obfs4" => first_existing(&[
            "/opt/torjet/lyrebird",
            "/usr/bin/lyrebird",
            "/usr/bin/obfs4proxy",
            "/usr/local/bin/lyrebird",
            "/usr/local/bin/obfs4proxy",
        ]),
        "webtunnel" => first_existing(&[
            "/opt/torjet/lyrebird",
            "/usr/bin/lyrebird",
            "/usr/local/bin/lyrebird",
            "/usr/bin/webtunnel",
            "/usr/local/bin/webtunnel",
        ]),
        "snowflake" => first_existing(&[
            "/opt/torjet/snowflake-client",
            "/usr/bin/snowflake-client",
            "/usr/local/bin/snowflake-client",
        ]),
        "meek_lite" | "meek" => first_existing(&[
            "/opt/torjet/lyrebird",
            "/usr/bin/lyrebird",
            "/usr/bin/obfs4proxy",
            "/usr/local/bin/lyrebird",
        ]),
        "conjure" => first_existing(&[
            "/opt/torjet/conjure-client",
            "/usr/bin/conjure-client",
            "/usr/local/bin/conjure-client",
        ]),
        _ => None,
    }
}

pub fn has_nft() -> bool {
    first_existing(&["/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft"]).is_some()
}

pub fn find_nft_bin() -> &'static str {
    first_existing(&["/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft"]).unwrap_or("nft")
}

fn first_existing(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| Path::new(p).exists())
}

/// Where install.sh puts the torjet binary.
pub const BIN_PATH: &str = "/usr/local/bin/torjet";
pub const OPT_DIR: &str = "/opt/torjet";
pub const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/torjet.service";

pub const CONFIG_DIR: &str = "/etc/torjet";
pub const CONFIG_TOML_PATH: &str = "/etc/torjet/config.toml";
pub const TORRC_CUSTOM_PATH: &str = "/etc/torjet/torrc.custom";
/// Legacy/exported torrc path. In v1.0+, the daemon generates `RUNTIME_TORRC_PATH`
/// deterministically from `config.toml` and migrates legacy `/etc/torjet/torrc` once.
pub const TORRC_PATH: &str = "/etc/torjet/torrc";
pub const RUNTIME_TORRC_PATH: &str = "/run/torjet/torrc";

pub const DATA_DIR: &str = "/var/lib/torjet";
pub const ONION_DIR: &str = "/var/lib/torjet/onion";
pub const RUN_DIR: &str = "/run/torjet";
pub const LOG_DIR: &str = "/var/log/torjet";

pub const IPC_SOCKET_PATH: &str = "/run/torjet/torjet.sock";
pub const DAEMON_PID_PATH: &str = "/run/torjet/torjetd.pid";
pub const MODE_STATE_PATH: &str = "/run/torjet/mode";
pub const COOKIE_PATH: &str = "/run/torjet/control_auth_cookie";

/// Dedicated cgroup v2 leaf directories for kernel-enforced split tunneling.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const CGROUP_TUNNEL_NAME: &str = "torjet-tunnel";
pub const CGROUP_BYPASS_NAME: &str = "torjet-bypass";
pub const CGROUP_TUNNEL_DIR: &str = "/sys/fs/cgroup/torjet-tunnel";
pub const CGROUP_BYPASS_DIR: &str = "/sys/fs/cgroup/torjet-bypass";

/// Dedicated, shell-less system user that Tor itself runs as. Only this
/// UID is exempted from the transparent-redirect firewall rules, which is
/// what lets us force everything else (including root) through the tunnel.
pub const TOR_USER: &str = "torjet-tor";
/// Optional group granting unprivileged desktop users socket access to torjetd.
pub const IPC_GROUP: &str = "torjet";

pub const SOCKS_PORT: u16 = 9050;
pub const TRANS_PORT: u16 = 9040;
pub const DNS_PORT: u16 = 5353;
pub const CONTROL_PORT: u16 = 9051;

pub const VIRTUAL_ADDR_NET: &str = "10.192.0.0/10";
