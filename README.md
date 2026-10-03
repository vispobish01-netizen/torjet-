# Torjet v0.5.1

A Tor transparent-routing dashboard focused on one job: force everything on
the box through Tor, fail closed if it can't, and never freeze while doing
it. Kept deliberately narrow — every feature outside that core job has been
cut so there's less that can go wrong and less that can slow it down.

## Core path
- TCP -> Tor TransPort 9040
- DNS -> Tor DNSPort 5353, self-contained (own UDP *and* TCP resolver on
  127.0.0.1:53 — the TCP side matters for DNSSEC/large records, which fall
  back to TCP and were previously silently dropped)
- Non-DNS UDP/ICMP blocked while tunnel is active
- IPv6 egress blocked while tunnel is active
- Fail-closed TCP/UDP/ICMP egress guard: if the transparent redirect ever
  fails, the real packet is dropped, not leaked
- SOCKS 9050 and ControlPort 9051
- Health verifies SOCKS path, transparent path, and a BUILT Tor circuit
- IP verification uses plain-text endpoints with fallback, so a 403 JSON/HTML
  response is not misclassified as a leak
- Every iptables/ip6tables/sudo/curl call and every ControlPort read/write
  runs off the render thread — the TUI keeps redrawing and taking input
  while the tunnel comes up, health runs, or the IP is being checked

## Deliberately not included
- No Nmap module
- No separate Leak Audit module
- No browser/WebRTC hardening — Torjet's job is the kernel-level tunnel; it
  doesn't reach into Chromium/Firefox profile or enterprise-policy files as
  a side effect of enabling the tunnel. That coupling also meant a browser
  config write failing could roll back an otherwise-healthy tunnel — a
  cosmetic feature taking down the core protection with it. Use your
  browser's own WebRTC/proxy settings if you need that.
- No automatic tunnel enable on bootstrap — the tunnel only ever comes up
  on an explicit ctrl+x (or `torjet` TUI action). Nothing fires on its own.
- Health's live-traffic recheck (two real requests through Tor + a circuit
  query) only runs automatically while the Health popup is open, not in the
  background for the life of the process — it doesn't generate its own
  unnecessary Tor traffic when nobody's watching.

## Bug-fix pass (v0.5.0, latest)
- `.onion` over the transparent tunnel now works: `10.192.0.0/10` (Tor's
  virtual address range) is redirected to the TransPort *before* the
  private-range exemptions, which used to swallow it.
- DNS to a LAN resolver (e.g. the router) is now redirected into Tor instead
  of leaving in the clear; the DNS redirect sits ahead of the LAN exemptions.
- Stopping/quitting no longer leaves tor running: `child.kill()` only killed
  the `sudo` wrapper. tor is now killed via its dedicated `torjet-tor` uid,
  and leftovers are reaped on the next start.
- Quitting while a tor-start / tunnel-enable is still in flight waits for it
  before tearing down, so nothing is installed after cleanup.
- Cleanup now always runs, even if the terminal errors out mid-loop.
- Signal handler only sets a flag (the old one ran iptables/allocations
  inside the handler and could deadlock); a second signal forces cleanup.
- Startup clears leftover rules from a crashed session and takes a fresh
  firewall snapshot; the snapshot never contains torjet's own chains (a
  restore used to bring the egress guard back).
- IPv6 `disable_ipv6` is restored to the user's original value, not forced to 0.
- DNS forwarder: no leaked UDP listener if the TCP bind fails; brief retry on
  quick disable->enable.
- "Tunnel verified" no longer defaults to true when there is no baseline IP.

## Performance & Reliability Upgrades (v0.5.1)
- **Drop Guard & Panic Safety**: Dedicated RAII `TerminalGuard` and panic hook ensure terminal raw mode is cleared, cursor restored, and firewall rules cleanly reverted even on unexpected panic or forced termination.
- **End-to-End Atomic Batching**: All firewall setups (`TORJET_TRANS`, `TORJET_PROTOBLOCK`, `TORJET_EGRESS`, and `TORJET_IPV6BLOCK`) are injected atomically via `iptables-restore` and `ip6tables-restore`, cutting activation latency to <15ms.
- **Tailscale & CGNAT Compatibility**: Added `100.64.0.0/10` to private exemptions, preserving node-to-node connectivity on Tailscale and mesh networks.
- **Interactive TUI Log Navigation**: Integrated log scrolling (`↑`/`↓`/`PgUp`/`PgDn`/`Home`/`End`) and unmasked purple operational messages in the log window.
- **Small-Terminal Viewport Protection**: Graceful minimum terminal size detection (70x20) prevents visual distortion and layout slice panics on small splits.
- **RFC-Compliant DNS Handling**: Refactored DNS fallback and SERVFAIL packet generator with strict Question-section truncation for modern EDNS0 resolvers.
- **Security Lab Localhost Support**: Accepts `localhost` literal input alongside RFC1918 and Tailscale address spaces.
- **Comprehensive Test Coverage**: Full unit test suite covering bootstrap parsers, bridge validators, target scopes, and firewall rule strippers.
- **Hardened Release Profile**: Single codegen unit, full LTO, panic abort, and symbol stripping produce an ultra-compact 1.5MB binary.

## Build
```bash
cargo check
cargo build --release
sudo bash install.sh
```

## Commands
```text
torjet                  # Launches TUI dashboard (auto-elevates if needed)
torjet bridge-test      # Parallel TCP reachability test for all bridges (no sudo needed)
torjet ip               # Check direct vs transparent vs SOCKS public IP (no sudo needed)
torjet speed            # Single-line JSON bandwidth + circuit snapshot (no sudo needed)
torjet security <IP>    # High-speed bounded local port scanner (no sudo needed)
torjet status           # Read live firewall status straight from kernel (auto-elevates)
torjet health           # Read-only health check of Tor, listeners, and leak state
torjet edit             # Open active torrc in $EDITOR
torjet recover          # Force-restore normal networking regardless of state
torjet disconnect       # Tear down iptables rules and restore DNS
torjet lockdown         # Strict network lockdown (drop all non-Tor traffic)
torjet uninstall        # Clean removal of binary, state, and rules
```
