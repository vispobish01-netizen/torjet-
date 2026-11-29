mod cli_cmds;
mod config;
mod control;
mod daemon;
mod dns;
mod health;
mod ipc;
mod ipcheck;
mod network;
mod paths;
mod process;
mod torrc;
mod tui;

use clap::{Parser, Subcommand};
use colored::Colorize;

#[derive(Parser)]
#[command(
    name = "torjet",
    about = "Daemonized transparent Tor & split-tunneling engine with nftables leak protection",
    version
)]
struct Cli {
    /// Profile to apply when launching standalone TUI (balanced, strict, bridges, proxy-chain)
    #[arg(long)]
    profile: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run headless background daemon (used by systemd `torjet.service` and `torjet up`)
    Daemon {
        /// Automatically start Tor and enable the transparent tunnel on boot
        #[arg(long)]
        up: bool,
    },
    /// Start background daemon (if needed), boot Tor, and enable the transparent tunnel
    #[command(alias = "connect", alias = "start")]
    Up {
        /// Apply profile before connecting (balanced, strict, bridges, proxy-chain)
        #[arg(long)]
        profile: Option<String>,
        /// Maximum seconds to wait for Tor bootstrap + exit verification
        #[arg(long, default_value_t = 120)]
        timeout: u64,
    },
    /// Disable transparent tunnel rules and restore DNS
    #[command(alias = "disconnect", alias = "stop")]
    Down {
        /// Also stop the Tor daemon
        #[arg(long)]
        stop_tor: bool,
        /// Also shut down the background torjetd daemon
        #[arg(long)]
        kill_daemon: bool,
    },
    /// Run a single application forced through Tor via kernel cgroup v2 split tunneling
    Run {
        /// Also export ALL_PROXY/HTTP_PROXY/HTTPS_PROXY=socks5h://127.0.0.1:9050
        #[arg(long)]
        socks_env: bool,
        /// Command and arguments to run inside the Tor cgroup
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Run a single application bypassing the active global Tor tunnel via kernel cgroup v2
    Bypass {
        /// Command and arguments to exempt from transparent routing
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// Emergency fail-closed network lockdown (drops all non-Tor egress, LAN DNS, IPv6, FORWARD)
    Lockdown,
    /// Force-restore normal networking regardless of current state
    Recover,
    /// Show live kernel firewall & daemon status
    Status {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// One-shot JSON bandwidth, route & verification snapshot for bar widgets (Waybar/Omarchy)
    Speed,
    /// Run unified Health + Real Leak & Exposure Audit (kernel + /proc/net + live path)
    #[command(alias = "audit")]
    Health,
    /// Check public IP (direct vs. Tor SOCKS vs. transparent tunnel + consensus exit IPs)
    Ip,
    /// Request a new Tor circuit/identity (SIGNAL NEWNYM + clear DNS cache)
    NewIp,
    /// Show recent DNS queries resolved through Torjet's caching forwarder
    DnsLog,
    /// Configure Tor Exit country codes (e.g. `DE,NL` or `auto`)
    Exit {
        /// Comma-separated ISO country codes or `auto`
        countries: String,
        /// Require strict node matching (`StrictNodes 1`)
        #[arg(long)]
        strict: bool,
    },
    /// Manage Tor bridges (list, add, remove, rotate, test, fetch)
    Bridges {
        #[command(subcommand)]
        action: Option<BridgeSubcommand>,
    },
    /// Fetch default bridges from Tor Project Moat
    FetchBridges {
        #[arg(short, long)]
        transport: Option<String>,
        #[arg(short, long)]
        all: bool,
        #[arg(short, long)]
        replace: bool,
        #[arg(long)]
        append: bool,
        #[arg(long)]
        test: bool,
    },
    /// TCP-connect to each configured bridge and report reachability
    BridgeTest,
    /// Manage local `.onion` hidden service port forwards
    Onion {
        #[command(subcommand)]
        action: OnionSubcommand,
    },
    /// Manage `/etc/torjet/config.toml` and verify generated `torrc`
    Config {
        #[command(subcommand)]
        action: ConfigSubcommand,
    },
    /// [ADVANCED] Inspect, edit, verify, or reset custom raw torrc overrides (`/etc/torjet/torrc.custom`)
    Torrc {
        #[command(subcommand)]
        action: Option<TorrcSubcommand>,
    },
    /// Edit `/etc/torjet/config.toml` (or `--torrc` for `/etc/torjet/torrc.custom`) in $EDITOR
    Edit {
        /// Edit advanced raw torrc overrides (`/etc/torjet/torrc.custom`) instead of config.toml
        #[arg(long)]
        torrc: bool,
    },
    /// Remove torjet: stop daemon, restore networking, delete binary/units
    Uninstall {
        #[arg(long)]
        purge: bool,
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum BridgeSubcommand {
    /// List configured bridges
    List,
    /// Add a custom bridge line
    Add {
        /// Bridge line (with or without leading `Bridge `)
        line: String,
    },
    /// Remove bridge by 1-based index
    Remove { index: usize },
    /// Rotate primary bridge
    Rotate,
    /// Test reachability of configured bridges
    Test,
    /// Fetch bridges from Tor Project Moat
    Fetch {
        #[arg(short, long)]
        transport: Option<String>,
        #[arg(short, long)]
        all: bool,
        #[arg(short, long)]
        replace: bool,
        #[arg(long)]
        append: bool,
        #[arg(long)]
        test: bool,
    },
}

#[derive(Subcommand)]
enum OnionSubcommand {
    /// List configured onion services and their .onion hostnames
    List,
    /// Add a hidden service port forward (e.g. `ssh 22 127.0.0.1:22`)
    Add {
        name: String,
        virtual_port: u16,
        target: String,
    },
    /// Remove a hidden service by name
    Remove { name: String },
}

#[derive(Subcommand)]
enum ConfigSubcommand {
    /// Print current config.toml
    Show,
    /// Print config file path
    Path,
    /// Edit config.toml in $EDITOR and validate
    Edit,
    /// Validate config.toml + generated torrc using `tor --verify-config`
    Verify,
}

#[derive(Subcommand)]
enum TorrcSubcommand {
    /// Print `/etc/torjet/torrc.custom` (or complete rendered `/run/torjet/torrc` with `--rendered`)
    Show {
        #[arg(long)]
        rendered: bool,
    },
    /// Print raw custom torrc path (`/etc/torjet/torrc.custom`)
    Path,
    /// Edit `/etc/torjet/torrc.custom` in $EDITOR with pre-commit `tor --verify-config` check [ADVANCED]
    Edit {
        /// Skip confirmation prompt (still enforces `tor --verify-config` validation)
        #[arg(short, long)]
        yes: bool,
    },
    /// Validate `/etc/torjet/torrc.custom` and check for protected directive conflicts
    Verify,
    /// Clear all custom overrides in `/etc/torjet/torrc.custom`
    Reset {
        #[arg(short, long)]
        yes: bool,
    },
}

pub fn require_root_fn(action: &str) {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    if let Ok(exe) = std::env::current_exe() {
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        let mut cmd = std::process::Command::new("sudo");
        cmd.arg(
            "--preserve-env=WAYLAND_DISPLAY,XDG_RUNTIME_DIR,TERM,COLORTERM,LANG,LINES,COLUMNS,EDITOR,VISUAL",
        );
        cmd.arg(exe);
        cmd.args(args);

        if let Ok(status) = cmd.status() {
            std::process::exit(status.code().unwrap_or(1));
        }
    }

    let cmd = if action.is_empty() {
        "torjet".to_string()
    } else {
        format!("torjet {action}")
    };
    eprintln!("{}", format!("{cmd} requires root — try: sudo {cmd}").red());
    std::process::exit(1);
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        None => tui::run(cli.profile),
        Some(Commands::Daemon { up }) => {
            require_root_fn("daemon");
            daemon::run_headless_daemon(up)
        }
        Some(Commands::Up { profile, timeout }) => cli_cmds::up(profile, timeout),
        Some(Commands::Down {
            stop_tor,
            kill_daemon,
        }) => cli_cmds::down(stop_tor, kill_daemon),
        Some(Commands::Run { socks_env, command }) => cli_cmds::run_in_tunnel(command, socks_env),
        Some(Commands::Bypass { command }) => cli_cmds::run_bypass(command),
        Some(Commands::Lockdown) => cli_cmds::lockdown(),
        Some(Commands::Recover) => {
            require_root_fn("recover");
            cli_cmds::recover()
        }
        Some(Commands::Status { json }) => {
            if !ipc::daemon_alive() && unsafe { libc::geteuid() } != 0 {
                require_root_fn("status");
            }
            cli_cmds::status(json)
        }
        Some(Commands::Speed) => cli_cmds::speed(),
        Some(Commands::Health) => {
            require_root_fn("health");
            cli_cmds::health()
        }
        Some(Commands::Ip) => cli_cmds::ip_info(),
        Some(Commands::NewIp) => {
            if let Err(e) = cli_cmds::new_ip() {
                if format!("{e:#}").to_ascii_lowercase().contains("permission denied") {
                    require_root_fn("new-ip");
                }
                Err(e)
            } else {
                Ok(())
            }
        }
        Some(Commands::DnsLog) => cli_cmds::dns_log(),
        Some(Commands::Exit { countries, strict }) => {
            if !ipc::daemon_alive() && unsafe { libc::geteuid() } != 0 {
                require_root_fn("exit");
            }
            cli_cmds::set_exit(countries, strict)
        }
        Some(Commands::Bridges { action }) => match action {
            None | Some(BridgeSubcommand::List) => cli_cmds::bridges_list(),
            Some(BridgeSubcommand::Add { line }) => {
                if !ipc::daemon_alive() && unsafe { libc::geteuid() } != 0 {
                    require_root_fn("bridges add");
                }
                cli_cmds::bridges_add(line)
            }
            Some(BridgeSubcommand::Remove { index }) => {
                if !ipc::daemon_alive() && unsafe { libc::geteuid() } != 0 {
                    require_root_fn("bridges remove");
                }
                cli_cmds::bridges_remove(index)
            }
            Some(BridgeSubcommand::Rotate) => {
                if !ipc::daemon_alive() && unsafe { libc::geteuid() } != 0 {
                    require_root_fn("bridges rotate");
                }
                cli_cmds::bridges_rotate()
            }
            Some(BridgeSubcommand::Test) => {
                if unsafe { libc::geteuid() } != 0 && network::transparent_hook_active() {
                    require_root_fn("bridges test");
                }
                cli_cmds::bridge_test()
            }
            Some(BridgeSubcommand::Fetch {
                transport,
                all,
                replace,
                append,
                test,
            }) => {
                if !ipc::daemon_alive() && unsafe { libc::geteuid() } != 0 {
                    require_root_fn("bridges fetch");
                }
                let replace_opt = if replace {
                    Some(true)
                } else if append {
                    Some(false)
                } else {
                    None
                };
                cli_cmds::fetch_bridges(transport, all, replace_opt, test)
            }
        },
        Some(Commands::FetchBridges {
            transport,
            all,
            replace,
            append,
            test,
        }) => {
            if !ipc::daemon_alive() && unsafe { libc::geteuid() } != 0 {
                require_root_fn("fetch-bridges");
            }
            let replace_opt = if replace {
                Some(true)
            } else if append {
                Some(false)
            } else {
                None
            };
            cli_cmds::fetch_bridges(transport, all, replace_opt, test)
        }
        Some(Commands::BridgeTest) => {
            if unsafe { libc::geteuid() } != 0 && network::transparent_hook_active() {
                require_root_fn("bridge-test");
            }
            cli_cmds::bridge_test()
        }
        Some(Commands::Onion { action }) => match action {
            OnionSubcommand::List => cli_cmds::onion_list(),
            OnionSubcommand::Add {
                name,
                virtual_port,
                target,
            } => {
                require_root_fn("onion add");
                cli_cmds::onion_add(name, virtual_port, target)
            }
            OnionSubcommand::Remove { name } => {
                require_root_fn("onion remove");
                cli_cmds::onion_remove(name)
            }
        },
        Some(Commands::Config { action }) => match action {
            ConfigSubcommand::Show => cli_cmds::config_show(),
            ConfigSubcommand::Path => {
                println!("{}", paths::CONFIG_TOML_PATH);
                Ok(())
            }
            ConfigSubcommand::Edit => {
                require_root_fn("config edit");
                cli_cmds::edit_config()
            }
            ConfigSubcommand::Verify => cli_cmds::config_verify(),
        },
        Some(Commands::Torrc { action }) => match action {
            None => cli_cmds::torrc_show(false),
            Some(TorrcSubcommand::Show { rendered }) => cli_cmds::torrc_show(rendered),
            Some(TorrcSubcommand::Path) => {
                println!("{}", paths::TORRC_CUSTOM_PATH);
                Ok(())
            }
            Some(TorrcSubcommand::Edit { yes }) => {
                require_root_fn("torrc edit");
                cli_cmds::torrc_edit(yes, yes)
            }
            Some(TorrcSubcommand::Verify) => cli_cmds::torrc_verify(),
            Some(TorrcSubcommand::Reset { yes }) => {
                require_root_fn("torrc reset");
                cli_cmds::torrc_reset(yes)
            }
        },
        Some(Commands::Edit { torrc: raw_torrc }) => {
            if raw_torrc {
                require_root_fn("edit --torrc");
                cli_cmds::torrc_edit(false, false)
            } else {
                require_root_fn("edit");
                cli_cmds::edit_config()
            }
        }
        Some(Commands::Uninstall { purge, yes }) => {
            require_root_fn("uninstall");
            cli_cmds::uninstall(purge, yes)
        }
    };

    if let Err(e) = result {
        eprintln!("{}", format!("torjet: error: {e:#}").red());
        std::process::exit(1);
    }
}
