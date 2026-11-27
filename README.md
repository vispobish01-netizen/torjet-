# Torjet v1.0.0

A daemonized, zero-leak transparent Tor & kernel split-tunneling engine for Linux with native `nftables`, per-app `cgroup v2` isolation, caching DNS monitor, anti-censorship bridge automation, and an interactive TUI dashboard.

## Architecture Highlights
- **Daemon + Client Split (`torjetd` + IPC)**: Run `torjet up` or `systemctl enable --now torjet` so the tunnel stays alive in the background even when terminals close. `torjet` TUI attaches cleanly over `/run/torjet/torjet.sock` (`SO_PEERCRED` authenticated) or runs standalone when no daemon is active.
- **Native Atomic `nftables` (`table inet torjet`)**: Single atomic transaction handles IPv4 + IPv6 + `FORWARD` (blocking Docker/VM/hotspot bypasses) without snapshotting or wiping unrelated firewall rules, with automatic `iptables-restore` fallback.
- **Zero-Leak Protections**:
  - `.onion` (`10.192.0.0/10`) redirected before RFC1918 exemptions in NAT and explicitly dropped in `filter_output` if unredirected.
  - Interface-scoped VPN bypass (`oifname "tailscale0"`) instead of blanket CGNAT (`100.64.0.0/10`) exemption.
  - `systemd-resolved` stub (`127.0.0.53`) + all external port-53 queries redirected to Tor `DNSPort` (`5353`), with `/etc/resolv.conf` tamper-repair every 2s.
  - IPv6 blocked cleanly inside `nftables` without stripping `::1` loopback.
  - Stale clearnet TCP sockets (excluding `torjet-tor`, loopback, and LAN) reset cleanly on enable.
- **Per-App Split Tunneling (`cgroup v2`)**:
  - `torjet run [--socks-env] <cmd...>` forces a single app (including static Go/Rust binaries) through Tor even when the global tunnel is OFF.
  - `torjet bypass <cmd...>` exempts an app from the active global tunnel.
- **Structured Config (`/etc/torjet/config.toml`)**:
  - Automatically migrates legacy `/etc/torjet/torrc` bridges/options once.
  - Deterministically generates `/run/torjet/torrc` and verifies it via `tor --verify-config` before spawning Tor.
  - Supports **Upstream Proxy Chaining** (`socks5://` / `http://` for Tor over Xray/sing-box/SSH), Exit country configuration, `.onion` hidden-service forwards, and automatic bridge failover on stalled bootstraps.
- **Caching Pipelined DNS Forwarder + Live Monitor**:
  - UDP + multi-query pipelined TCP DNS forwarder with TTL-aware in-memory cache (cleared on `NEWNYM`), live query analytics (`Hits%`, `Avg latency`, `NXDOMAIN`, `.onion`), domain filtering (`/`), and sorting (`s`).
- **Interactive TUI Dashboard**:
  - **Visual Circuit Topology & GeoIP**: Multi-hop circuit path viewer (`[You] ─▶ [Guard] ─▶ [Middle] ─▶ [Exit] ─▶ [Web]`) with GeoIP country codes, exit IPs, per-circuit stream counts, and instant circuit closing/rebuild (`x`).
  - **Smart Logs**: Consecutive repeat collapsing (`×N`, toggle `d`), live substring search (`/`), severity filter (`f`), and scroll-pause indicator.
  - **Live Cgroup Apps Tab (`[4] Apps`)**: Inspect active processes attached to `torjet_tunnel` and `torjet_bypass`.
  - **One-Key Bridge Auto-Best (`B`)**: Fetch bridges from `bridges.torproject.org` (Moat) or paste custom bridges, probe latency, and auto-apply the top 3 fastest bridges.
  - **Mouse + Clipboard + Universal Themes**: Full mouse click/wheel navigation, OSC 52 clipboard copy (`c`), instant lockdown (`!`), help overlay (`?`), and live theme switching (`t`).
- **Unified Health + Real Leak Auditor**:
  - Parallelized kernel/DNS/consensus checks plus live `/proc/net/tcp{,6}` socket scanning (`torjet audit` / `torjet health` / `h` in TUI).

## Build & Install
```bash
cargo build --release --locked
sudo bash install.sh             # or: sudo bash install.sh --systemd
```

Arch Linux packaging is also provided via [PKGBUILD](PKGBUILD) (`makepkg -si`).

## Theme Customization (Any Linux Distro)
By default (`theme = "auto"` in `/etc/torjet/config.toml`), Torjet works everywhere with zero desktop dependencies and checks in order:
1. **`~/.config/torjet/theme.toml`** — drop a custom TOML palette on any Linux distro/DE/WM (automatically hot-reloaded on save):
   ```toml
   background = "#0f111a"
   surface = "#181c28"
   foreground = "#d8dee9"
   accent = "#a678f5"
   cyan = "#56d4dd"
   green = "#4ade80"
   yellow = "#f2b84b"
   red = "#f7768e"
   ```
2. **Omarchy active theme** (`~/.config/omarchy/current/theme/colors.toml`) — automatically synced and live-reloaded when running under Omarchy.
3. **Pywal / Wallust** (`~/.cache/wal/colors.json`) — automatically synced on setups using `wal` or `wallust`.
4. **`onion-midnight`** built-in fallback.

Press `t` inside the TUI (or edit `TUI Theme` under `e`) to switch between `auto`, `onion-midnight`, `tokyo-night`, `catppuccin`, `terminal-ansi` (uses your terminal's 16 ANSI colors on any light/dark terminal), or detected external themes.

## TUI Controls
| Key / Mouse | Action |
|---|---|
| `ctrl+z` / `ctrl+x` | Start/Stop Tor engine · Toggle transparent tunnel |
| `ctrl+n` / `R` / `!` | Request new Tor exit (`NEWNYM`) · Rotate bridge · Emergency Lockdown |
| `1`..`4` (or click tab) | Switch `[1] Logs`, `[2] Circuits`, `[3] DNS`, `[4] Apps` |
| `/` / `f` / `d` | Live search filter (Logs/DNS) · Log level filter · Toggle log dedup |
| `s` | Sort DNS queries (`Recent` / `Slowest` / `Cache Hits`) |
| `↑`/`↓` (`j`/`k`) / `x` | Select circuit in `[2] Circuits` · Close & rebuild selected circuit |
| `b` (`B` in Moat) | Open Bridge Manager · Auto-select top 3 fastest Moat bridges |
| `e` / `p` / `t` | Exit & Firewall Settings · Profile Switcher · Cycle Theme |
| `h` / `i` / `c` / `?` | Leak Audit · Public Exit IP · Copy IP/route/`.onion` · Full Help |

## CLI Commands
```text
torjet                           # Launch TUI dashboard (attaches to torjetd or runs standalone)
torjet daemon [--up]             # Run headless background daemon
torjet up [--profile P]          # Start daemon, boot Tor, enable & verify transparent tunnel
torjet down [--stop-tor]         # Disable tunnel rules & restore DNS
torjet lockdown                  # Fail-closed kill-switch (drops all non-Tor egress, LAN DNS, IPv6, FORWARD)
torjet recover                   # Force-clean nftables/iptables, DNS, processes & sockets
torjet run [--socks-env] <CMD>   # Force a single app through Tor via kernel cgroup v2
torjet bypass <CMD>              # Run a single app outside the global Tor tunnel via cgroup v2
torjet status [--json]           # Live kernel & daemon status
torjet speed                     # Single-line JSON telemetry for bar widgets (Waybar / Omarchy)
torjet health | audit            # Parallelized Health + Leak Auditor (/proc/net + kernel + live path)
torjet ip                        # Inspect Direct vs SOCKS vs Transparent vs Consensus Exit IPs
torjet new-ip                    # Request fresh Tor circuit (SIGNAL NEWNYM + clear DNS cache)
torjet dns-log                   # Print recent DNS queries resolved through Torjet
torjet exit <COUNTRIES|auto>     # Configure Tor Exit country codes (--strict optional)
torjet bridges [list|add|remove|rotate|test|fetch]
torjet onion [list|add|remove]   # Manage local .onion hidden service port forwards
torjet config [show|path|edit|verify]
torjet uninstall [--purge] [--yes]
```
