<div align="center">

# TORJET `v1.0.1`

**Daemonized zero-leak transparent Tor router, kernel `cgroup v2` split-tunneler, caching DNS forwarder & real-time TUI control plane for Linux.**

[![CI](https://github.com/vispobish01-netizen/torjet-/actions/workflows/ci.yml/badge.svg)](https://github.com/vispobish01-netizen/torjet-/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/vispobish01-netizen/torjet-?color=a678f5&label=release)](https://github.com/vispobish01-netizen/torjet-/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-4ade80.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2021-56d4dd.svg)](https://www.rust-lang.org)
[![Kernel](https://img.shields.io/badge/linux-nftables%20%2B%20cgroup%20v2-f2b84b.svg)](#architecture)

</div>

---

Most "transparent Tor" scripts are fragile bash wrappers that flush your entire `iptables` firewall, silently leak IPv6 or `systemd-resolved` stub DNS, break Docker/VM `FORWARD` containment, ignore pre-existing TCP connections, and drop traffic without checking whether Tor actually exited cleanly.

**Torjet is a single compiled Rust binary** built around a persistent `torjetd` control daemon (`systemd` or on-demand), atomic single-transaction **`nftables`** (`table inet torjet`), **`cgroup v2`** socket split-tunneling, a **pipelined caching DNS forwarder**, an independent **`/proc/net` leak auditor**, and an interactive **TUI dashboard**.

---

## Architecture

```text
  ┌─────────────────────────── User Space & Telemetry ───────────────────────────┐
  │                                                                              │
  │   torjet (TUI)  ──┐                                                          │
  │   torjet CLI      ├──▶  /run/torjet/torjet.sock (JSON IPC + SO_PEERCRED)     │
  │   Waybar/Status ──┘                         │                                │
  │                                             ▼                                │
  │                       ┌───────────────────────────────────────┐              │
  │                       │        torjetd (DaemonCore)           │              │
  │                       │  • Tor process + ControlPort :9051    │              │
  │                       │  • Auto-failover stalled bridges      │              │
  │                       │  • /etc/resolv.conf 2s integrity guard│              │
  │                       │  • Caching UDP+TCP DNS (:53 -> :5353) │              │
  │                       └───────────────────┬───────────────────┘              │
  └───────────────────────────────────────────┼──────────────────────────────────┘
                                              │
  ┌───────────────────────────────────────────▼──────────────────────────────────┐
  │                    Linux Kernel Containment (Atomic nftables)                │
  │                                                                              │
  │  table inet torjet (Global)              table inet torjet_apps (Per-App)    │
  │  • Exempt ONLY UID `torjet-tor` & lo     • socket cgroupv2 "torjet-tunnel"   │
  │  • .onion 10.192.0.0/10 pre-RFC1918 NAT  • socket cgroupv2 "torjet-bypass"   │
  │  • UDP/ICMP blocked · IPv6 egress drop                                       │
  │  • FORWARD chain drop (Docker/VM guard)                                      │
  │  • 127.0.0.53 stub + :53 -> :5353 DNSPort                                    │
  └───────────────────────────────────────────┬──────────────────────────────────┘
                                              │
                                              ▼
     Tor (`torjet-tor` UID) ─▶ TransPort :9040 / SocksPort :9050 / DNSPort :5353
             └─▶ Direct Relays · Pluggable Transports (obfs4/webtunnel/snowflake)
                 or Upstream Proxy Chain (socks5 / http -> Xray / sing-box / SSH)
```

---

## Leak-Surface Matrix

| Leak Vector | Legacy Wrappers | Torjet `v1.0.0` |
|---|---|---|
| **Firewall collisions** | Flush/overwrite all `iptables` rules | Isolated **`table inet torjet`** loaded atomically via `nft -f -` (`iptables-restore` fallback); never wipes unrelated chains |
| **Static Go/Rust binaries** | Ignore `ALL_PROXY`/`LD_PRELOAD` | **`torjet run <cmd>`** attaches PID to kernel `cgroup v2` (`/sys/fs/cgroup/torjet-tunnel`), forcing every socket at kernel `OUTPUT` |
| **`.onion` `10.192.0.0/10` trap** | Skipped after RFC1918 `10.0.0.0/8` bypass | `.onion` CIDR explicitly redirected *before* RFC1918 exemptions in NAT, and unredirected egress is explicitly dropped |
| **`systemd-resolved` bypass** | Queries slip out via `127.0.0.53` | Redirects `127.0.0.53:53` & all `:53` UDP/TCP through caching forwarder → `DNSPort :5353`, plus 2s `/etc/resolv.conf` tamper repair |
| **Docker / VM / Hotspot leaks** | `OUTPUT`-only rules miss routed traffic | Drops non-loopback `FORWARD` hook traffic by default (`block_forward = true`) |
| **VPN CGNAT over-exemption** | Exempts all `100.64.0.0/10` | Scopes VPN exemption strictly to configured interfaces (e.g. `oifname "tailscale0"`) |
| **IPv6 leaks** | Disables `::1` or drops improperly | Drops non-loopback IPv6 egress inside `ip6 filter_output` while keeping `::1` healthy |
| **Pre-existing clearnet TCP** | Old sockets stay open unproxied | Terminates non-Tor clearnet TCP sockets via `ss -K` upon tunnel enable |
| **Broken `torrc` configs** | Writes `/etc/tor/torrc` & hopes it boots | Generates `/run/torjet/torrc` deterministically from `/etc/torjet/config.toml` and validates with `tor --verify-config` first |
| **Socket verification** | Trusts external HTTP check blindly | Audits live `/proc/net/tcp{,6}`, kernel ruleset, and cross-checks Tor consensus exit IPs (`ControlPort`) |

---

## Quickstart

### Build & Install

```bash
git clone https://github.com/vispobish01-netizen/torjet-.git
cd torjet-
cargo build --release --locked
sudo bash install.sh             # or: sudo bash install.sh --systemd
```

On **Arch Linux / Omarchy**, package directly via [PKGBUILD](PKGBUILD):

```bash
makepkg -si
```

### Runtime Dependencies
- **Required**: `tor`, `nftables` (or `iptables`), `curl`, `iproute2` (`ss`)
- **Optional pluggable transports**: `lyrebird` (`obfs4proxy`) for `obfs4`/`webtunnel`, `snowflake-client` for `snowflake`

---

## Core Workflows

### 1. Daemonized Global Tunnel & Fail-Closed Lockdown
```bash
sudo torjet up                   # Starts torjetd daemon, boots Tor, applies nftables, verifies exit
torjet                           # Attach interactive TUI from your normal user (over /run/torjet/torjet.sock)
sudo torjet lockdown             # Fail-closed emergency kill-switch: drops ALL non-Tor egress & LAN DNS
sudo torjet down                 # Disable tunnel & cleanly restore DNS
sudo torjet recover              # Force-clean nftables/iptables, DNS, orphan processes & sockets
```

### 2. Per-App Kernel Split Tunneling (`cgroup v2`)
Route just one tool through Tor without touching the rest of your system — or exempt an app while the global tunnel is up:
```bash
torjet run curl https://check.torproject.org/api/ip
torjet run --socks-env ./my-go-scanner
torjet bypass firefox
```

### 3. Anti-Censorship: Dynamic Moat (`bridgedb`), Custom Paste & Proxy Chaining
```bash
torjet fetch-bridges             # Fetch fresh bridgedb + builtin bridges from bridges.torproject.org (appends new ones safely)
torjet bridges test              # Parallel reachability + latency probe across configured bridges
torjet bridges rotate            # Move to next working bridge & reload Tor cleanly
```
Or chain Tor behind an existing censored-network tunnel (`Xray` / `sing-box` / SSH) by setting `upstream_proxy = "socks5://127.0.0.1:10808"` (or switching profile to `proxy-chain`).

### 4. Operating Profiles
| Profile | Behavior |
|---|---|
| `balanced` *(default)* | Transparent Tor + IPv6 egress block + `FORWARD` leak guard (RFC1918 LAN allowed) |
| `strict` | Same + blocks RFC1918 LAN access (`block_lan = true`) + 5-minute circuit rotation |
| `bridges` | Enforces `UseBridges` + automatic failover rotation on stalled bootstraps |
| `proxy-chain` | Routes Tor upstream via `socks5://` or `http://` proxy |
| `lockdown` *(runtime mode)* | Emergency kill-switch: drops all clearnet traffic and LAN DNS |

### 5. Onion Hidden Services & Diagnostics
```bash
torjet onion add webapp 80 127.0.0.1:8080   # Expose local service as a v3 .onion & inspect its hostname
torjet audit                                # Parallel kernel + /proc/net/tcp{,6} + live path leak auditor
torjet ip                                   # Direct vs SOCKS vs Transparent vs Consensus Exit IPs
torjet speed                                # Compact JSON telemetry for Waybar / Polybar / Omarchy bars
```

---

## Interactive TUI Dashboard

Launching `torjet` (attaching unprivileged to `torjetd` when your user is in group `torjet`, or running `sudo torjet` standalone) opens a mouse- and keyboard-driven control center:

- **`[1] Logs`**: Consecutive duplicate collapsing (`×N`, toggle `d`), live substring search (`/`), level filter (`f`: `All` / `Signals` / `Errors`), and auto-scroll pause on scroll-up.
- **`[2] Circuits & Streams`**: Live visual multi-hop path topology (`[You] ─▶ [Guard] ─▶ [Middle] ─▶ [Exit] ─▶ [Web]`) enriched with relay IPs and GeoIP country badges (`GETINFO ip-to-country`), attached streams, `.onion` hostnames, and instant circuit closing/rebuild (`x`).
- **`[3] DNS Monitor`**: Real-time query table from Torjet's pipelined caching DNS forwarder with cache hit rate (`Hits%`), average latency, `NXDOMAIN`/`.onion` counters, live domain filtering (`/`), and sorting (`s`: `Recent` / `Slowest` / `Cache Hits`).
- **`[4] Apps`**: Live list of processes isolated inside `/sys/fs/cgroup/torjet-tunnel` and `/sys/fs/cgroup/torjet-bypass`.
- **Bridge Manager (`b`)**: Fetches dynamic `bridgedb` pools (`/moat/circumvention/settings`) plus `defaults`/`builtin`, prioritizes bridges not yet configured, defaults to **Append** mode (keeping existing user bridges intact even when a new bridge reuses an IP with a new port/cert), supports parallel probe (`t`), **Auto-Best Top 3** (`B`), and multi-line paste (`n`).
- **Diagnostic Hint Banner**: Automatically surfaces actionable hints (e.g., `ExcludeNodes` conflicts or clock skew) directly inside the `Status` panel.
- **OSC 52 Clipboard (`c`)**: Copies your verified Exit IP, selected circuit route, or `.onion` address over local Wayland/X11 or SSH sessions.

### Keybindings & Mouse

| Input | Action |
|---|---|
| `ctrl+z` / `ctrl+x` | Start/Stop Tor · Enable/Disable transparent tunnel |
| `ctrl+n` / `R` / `!` | New Tor identity (`NEWNYM` + flush DNS cache) · Rotate bridge · Emergency Lockdown |
| `1`..`4` / Left-Click Tab | Switch between Logs, Circuits, DNS Monitor, and Apps |
| `Mouse Wheel` / `↑` `↓` `PgUp` `PgDn` | Scroll logs or select circuits/apps/bridges |
| `/` / `f` / `d` / `s` | Inline filter · Log severity filter · Log dedup · DNS sort mode |
| `x` / `Del` *(Circuits)* | Close selected Tor circuit (`CLOSECIRCUIT`) and build a new path |
| `b` / `B` *(in Moat)* | Bridge Manager · Auto-probe & apply Top 3 fastest reachable bridges |
| `e` / `p` / `t` | Exit Country & Firewall Settings · Profiles · Cycle TUI Theme |
| `E` *(Shift+e)* | Advanced raw `torrc` editor/viewer (`/etc/torjet/torrc.custom`, ⚠ Expert Only) |
| `h` / `i` / `c` / `?` | Leak Audit · IP Verification · OSC 52 Copy · Full Help Overlay |
| `q` / `ctrl+c` / `ctrl+q` | Detach/quit · Clean exit · Force remote daemon teardown |

---

## Cross-Distro Theme Engine

Torjet adapts cleanly to any Linux terminal and desktop setup with zero desktop environment dependencies. With `theme = "auto"` (default) in `/etc/torjet/config.toml`, it checks in order:

1. **`~/.config/torjet/theme.toml`** *(universal custom user palette, live-reloaded on save, works without `sudo`)*:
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
2. **Omarchy active theme** (`~/.config/omarchy/current/theme/colors.toml`) — automatically synced and live-reloaded when `omarchy` themes switch.
3. **Pywal / Wallust** (`~/.cache/wal/colors.json`) — automatically synced when generated.
4. **`onion-midnight`** built-in fallback.

Press **`t`** in the TUI (or configure under **`e` → `TUI Theme`**) to cycle live between `auto`, `onion-midnight`, `tokyo-night`, `catppuccin`, `terminal-ansi` (uses pure 16 ANSI colors + transparent `Reset` background for any light/dark terminal or TTY), and detected external palettes.

---

## Configuration (`/etc/torjet/config.toml`)

Legacy `/etc/torjet/torrc` bridges/directives are migrated once on first run; advanced raw `torrc` directives can still be appended via `/etc/torjet/torrc.custom`.

```toml
[general]
profile = "balanced"
firewall_backend = "auto"        # "auto" (prefers nftables), "nftables", or "iptables"
auto_failover_bridges = true
bootstrap_stall_secs = 30
theme = "auto"                   # "auto", "onion-midnight", "tokyo-night", "catppuccin", "terminal-ansi"

[tor]
use_bridges = false
exit_nodes = []                  # e.g. ["CH", "DE"]
exclude_nodes = []
strict_nodes = false
max_circuit_dirtiness = 600
upstream_proxy = ""              # e.g. "socks5://127.0.0.1:10808"

[firewall]
block_ipv6 = true
block_forward = true
block_lan = false
tcp_reset_on_reject = true
bypass_interfaces = ["tailscale0"]
bypass_uids = []

[dns]
mode = "forwarder"               # "forwarder" (cached + DNS Monitor) or "redirect"
listen_addr = "127.0.0.1:53"
cache_ttl_secs = 60
log_queries = true
```

Validate configuration & generated `torrc` at any time without mutating firewall state:

```bash
torjet config verify
```

### Advanced Raw `torrc` Overrides (`/etc/torjet/torrc.custom`)

> **WARNING — ADVANCED USERS ONLY**  
> Directives in `/etc/torjet/torrc.custom` are appended directly to `/run/torjet/torrc` and bypass Torjet's profile guardrails. **Never override** `TransPort`, `DNSPort`, `ControlPort`, `SocksPort`, `DataDirectory`, `CookieAuthFile`, `User`, `RunAsDaemon`, or `DisableNetwork 1`, as doing so can break transparent routing or introduce traffic leaks.

Torjet validates every raw change via `tor --verify-config` before committing (with `visudo`-style re-edit recovery if invalid) and flags protected-directive conflicts:

```bash
torjet torrc show [--rendered]   # View custom overrides (or full effective /run/torjet/torrc)
sudo torjet torrc edit           # Edit /etc/torjet/torrc.custom in $EDITOR with pre-commit verification
sudo torjet edit --torrc         # Alias for torrc edit
torjet torrc verify              # Validate & scan for protected core directive conflicts
sudo torjet torrc reset          # Clear all custom overrides cleanly
```

You can also inspect, stage, verify (`v`), open `$EDITOR` (`e`), and apply overrides directly inside the TUI via **`Shift+E`** (`E`) or **`e` → `Raw torrc Overrides`** (`sudo torjet` required to save edits).

---

## Security Model & Scope

- **Strong containment against clearnet & local leaks**: Dedicated `torjet-tor` unprivileged UID, atomic `nftables` `inet` rules (`OUTPUT` + `FORWARD` + IPv6 + `.onion` protection + `cgroup v2`), root-verified `SO_PEERCRED` socket control, and live `/proc/net` audit.
- **Not a browser sandbox**: Transparent system-wide Tor routing isolates network traffic at the kernel level, not application-level browser fingerprinting, cookies, or malicious binaries running with explicit root UID bypasses. For high-risk web anonymity, continue using **Tor Browser** inside isolated environments alongside network containment.

---

## License

Released under the [MIT License](LICENSE).
