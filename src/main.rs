mod app;
mod cli_cmds;
mod control;
mod dns;
mod health;
mod ipcheck;
mod network;
mod paths;
mod process;
mod security;
mod torrc;
mod tui;
mod ui;

use clap::{Parser, Subcommand};
use colored::Colorize;

#[derive(Parser)]
#[command(name = "torjet", about = "Transparent Tor tunnel with a TUI dashboard", version)]
struct Cli {
    /// Profile to launch the dashboard with
    #[arg(long, default_value = "default")]
    profile: String,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Tear down torjet's iptables rules and restore normal networking
    Disconnect,
    /// Open the active torrc in $EDITOR
    Edit,
    /// TCP-connect to each configured bridge and report reachability
    BridgeTest,
    /// One-shot public IP check (direct vs. via Tor)
    Ip,
    /// Show exactly what's active right now, read straight from the kernel
    Status,
    /// Force-restore normal networking regardless of current state
    Recover,
    /// Run a read-only health check of Tor, listeners and firewall state
    Health,
    /// Run the authorized Security Lab TCP scanner
    Security { target: String },
    /// Emergency network lockdown (block all non-Tor traffic)
    Lockdown,
    /// Fast request to change public IP via Tor
    NewIp,
    /// Remove torjet: restore networking, stop tor, delete the binary
    Uninstall {
        /// Also delete /etc/torjet (torrc, bridges), tor data/logs and the torjet-tor user
        #[arg(long)]
        purge: bool,
        /// Don't ask for confirmation
        #[arg(short, long)]
        yes: bool,
    },
    /// One-shot JSON bandwidth + circuit snapshot for external tooling
    Speed,
}

fn require_root(action: &str) {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    // Auto-elevate seamlessly with sudo, preserving terminal, display and locale environment
    if let Ok(exe) = std::env::current_exe() {
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        let mut cmd = std::process::Command::new("sudo");
        cmd.arg("--preserve-env=WAYLAND_DISPLAY,XDG_RUNTIME_DIR,TERM,COLORTERM,LANG,LINES,COLUMNS");
        cmd.arg(exe);
        cmd.args(args);

        if let Ok(status) = cmd.status() {
            std::process::exit(status.code().unwrap_or(1));
        }
    }

    let cmd = if action.is_empty() { "torjet".to_string() } else { format!("torjet {action}") };
    eprintln!("{}", format!("{cmd} requires root — try: sudo {cmd}").red());
    std::process::exit(1);
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        None => {
            require_root("");
            tui::run(cli.profile)
        }
        Some(Commands::Disconnect) => {
            require_root("disconnect");
            cli_cmds::disconnect()
        }
        Some(Commands::Edit) => {
            require_root("edit");
            cli_cmds::edit()
        }
        Some(Commands::BridgeTest) => cli_cmds::bridge_test(),
        Some(Commands::Ip) => cli_cmds::ip_info(),
        Some(Commands::Status) => {
            require_root("status");
            cli_cmds::status()
        }
        Some(Commands::Recover) => {
            require_root("recover");
            cli_cmds::recover()
        }
        Some(Commands::Health) => {
            require_root("health");
            cli_cmds::health()
        }
        Some(Commands::Security { target }) => {
            cli_cmds::security_scan(&target)
        }
        Some(Commands::Lockdown) => {
            require_root("lockdown");
            cli_cmds::lockdown()
        }
        Some(Commands::Uninstall { purge, yes }) => {
            require_root("uninstall");
            cli_cmds::uninstall(purge, yes)
        }
        Some(Commands::NewIp) => {
            if let Err(e) = cli_cmds::new_ip() {
                if e.to_string().contains("Permission denied") {
                    require_root("new-ip");
                }
                Err(e)
            } else {
                Ok(())
            }
        }
        Some(Commands::Speed) => cli_cmds::speed(),
    };

    if let Err(e) = result {
        eprintln!("{}", format!("torjet: error: {e:#}").red());
        std::process::exit(1);
    }
}