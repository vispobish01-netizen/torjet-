#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "error: run as root: sudo bash install.sh [--systemd]" >&2
  exit 1
fi

install -Dm755 target/release/torjet /usr/local/bin/torjet

# Dedicated unprivileged system user for Tor itself (never owns /etc/torjet).
if ! id -u torjet-tor >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/torjet --create-home \
    --shell /usr/sbin/nologin torjet-tor
fi

# Dedicated IPC group allowing non-root desktop users (like $SUDO_USER)
# to attach the TUI, run `torjet run`, `torjet speed`, `torjet up/down` via torjetd.
if ! getent group torjet >/dev/null 2>&1; then
  groupadd --system torjet
fi
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  usermod -aG torjet "${SUDO_USER}" || true
fi

# Least-privilege directory permissions:
# - /etc/torjet owned by root:torjet-tor (0750) so sandboxed Tor cannot alter config/PTs.
install -d -o root -g torjet-tor -m 0750 /etc/torjet
install -d -o torjet-tor -g torjet-tor -m 0750 /var/lib/torjet /var/log/torjet
install -d -o root -g torjet-tor -m 1775 /run/torjet

# Keep /opt/torjet symlinks up to date with installed Tor & pluggable transports.
if command -v tor >/dev/null 2>&1; then
  mkdir -p /opt/torjet
  ln -sf "$(command -v tor)" /opt/torjet/tor
  if command -v lyrebird >/dev/null 2>&1; then
    ln -sf "$(command -v lyrebird)" /opt/torjet/lyrebird
  elif command -v obfs4proxy >/dev/null 2>&1; then
    ln -sf "$(command -v obfs4proxy)" /opt/torjet/lyrebird
  fi
  if command -v snowflake-client >/dev/null 2>&1; then
    ln -sf "$(command -v snowflake-client)" /opt/torjet/snowflake-client
  fi
  if command -v conjure-client >/dev/null 2>&1; then
    ln -sf "$(command -v conjure-client)" /opt/torjet/conjure-client
  fi
else
  echo "error: Tor binary is missing. Install Tor first (e.g. pacman -S tor lyrebird)" >&2
  exit 1
fi

install -Dm644 torjet.service /etc/systemd/system/torjet.service
systemctl daemon-reload >/dev/null 2>&1 || true

if [[ "${1:-}" == "--systemd" ]]; then
  systemctl enable --now torjet.service
  echo "Enabled and started torjet.service"
fi

echo "Installed torjet v1.0.0"
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  echo "Added ${SUDO_USER} to group 'torjet' (re-login to use daemon IPC without sudo)."
fi
echo "Commands:"
echo "  torjet                  # Interactive TUI (attaches to daemon or runs standalone)"
echo "  sudo torjet up          # Start background daemon & verify transparent tunnel"
echo "  sudo systemctl enable --now torjet   # Start automatically on boot"
echo "  sudo torjet uninstall [--purge]      # Clean removal"
