#!/usr/bin/env bash
# Usage: sudo bash uninstall.sh [--purge] [--yes]
# Thin wrapper around `torjet uninstall`. If the binary is already gone or
# broken, falls back to restoring networking by hand.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root: sudo bash uninstall.sh" >&2; exit 1; }

if [[ -x /usr/local/bin/torjet ]]; then
  exec /usr/local/bin/torjet uninstall "$@"
fi

echo "torjet binary not found — cleaning up manually"
for c in TORJET_EGRESS TORJET_PROTOBLOCK; do
  iptables -D OUTPUT -j "$c" 2>/dev/null; iptables -F "$c" 2>/dev/null; iptables -X "$c" 2>/dev/null
done
iptables -t nat -D OUTPUT -j TORJET_TRANS 2>/dev/null
iptables -t nat -F TORJET_TRANS 2>/dev/null; iptables -t nat -X TORJET_TRANS 2>/dev/null
ip6tables -D OUTPUT -j TORJET_IPV6BLOCK 2>/dev/null
ip6tables -F TORJET_IPV6BLOCK 2>/dev/null; ip6tables -X TORJET_IPV6BLOCK 2>/dev/null
pkill -KILL -u torjet-tor 2>/dev/null
rm -rf /run/torjet
if [[ " $* " == *" --purge "* ]]; then
  rm -rf /etc/torjet /var/lib/torjet /var/log/torjet
  userdel torjet-tor 2>/dev/null
fi
echo "done. If /etc/resolv.conf still says 'nameserver 127.0.0.1', restore your resolver (e.g. restart NetworkManager/systemd-resolved)."
