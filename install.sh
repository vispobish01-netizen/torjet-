#!/usr/bin/env bash
set -euo pipefail

install -Dm755 target/release/torjet /usr/local/bin/torjet

# Runtime user used by the firewall UID exemption and the Tor process.
if ! id -u torjet-tor >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/torjet --create-home \
    --shell /usr/sbin/nologin torjet-tor
fi

install -d -o torjet-tor -g torjet-tor /etc/torjet /var/lib/torjet /run/torjet /var/log/torjet

# Ensure /opt/torjet symlinks to active system binaries if not present
if [[ ! -x /opt/torjet/tor ]]; then
  if command -v tor >/dev/null 2>&1; then
    mkdir -p /opt/torjet
    ln -sf "$(command -v tor)" /opt/torjet/tor
    if command -v lyrebird >/dev/null 2>&1; then
      ln -sf "$(command -v lyrebird)" /opt/torjet/lyrebird
    fi
  else
    echo "error: Tor binary is missing. Install Tor first (e.g. pacman -S tor lyrebird)" >&2
    exit 1
  fi
fi

# BUG FIX: this used to bake its own copy of the default torrc directly
# into the installer, hardcoded and separate from torrc.rs::default_torrc()
# (the copy torjet itself writes on first run). The two had already drifted
# — this one was missing ExitNodes/StrictNodes and the bridge examples that
# were added to the real default later — so a fresh `sudo bash install.sh`
# install silently got an older, worse config than one set up by just
# running `sudo torjet` directly, and the divergence would only grow over
# time. Removed: torjet's own `torrc::ensure_exists()` (run on every `sudo
# torjet` / `sudo torjet edit`) already creates the file from the single
# real source of truth if it doesn't exist yet, with the correct ownership
# torjet needs.

echo "Installed torjet v0.5.0"
echo "Run: sudo torjet"
echo "Remove later with: sudo torjet uninstall [--purge]"
