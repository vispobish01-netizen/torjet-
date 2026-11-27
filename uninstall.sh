#!/usr/bin/env bash
# Usage: sudo bash uninstall.sh [--purge] [--yes]
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root: sudo bash uninstall.sh" >&2; exit 1; }

if [[ -x /usr/local/bin/torjet ]]; then
  exec /usr/local/bin/torjet uninstall "$@"
fi

echo "torjet binary not found — cleaning up manually"
systemctl disable --now torjet.service 2>/dev/null || true
rm -f /etc/systemd/system/torjet.service
systemctl daemon-reload 2>/dev/null || true

nft delete table inet torjet 2>/dev/null || true
nft delete table inet torjet_apps 2>/dev/null || true

for c in TORJET_EGRESS TORJET_PROTOBLOCK; do
  iptables -D OUTPUT -j "$c" 2>/dev/null; iptables -F "$c" 2>/dev/null; iptables -X "$c" 2>/dev/null
done
iptables -D FORWARD -j TORJET_FORWARD 2>/dev/null; iptables -F TORJET_FORWARD 2>/dev/null; iptables -X TORJET_FORWARD 2>/dev/null
iptables -t nat -D OUTPUT -j TORJET_TRANS 2>/dev/null
iptables -t nat -F TORJET_TRANS 2>/dev/null; iptables -t nat -X TORJET_TRANS 2>/dev/null
ip6tables -D OUTPUT -j TORJET_IPV6BLOCK 2>/dev/null; ip6tables -F TORJET_IPV6BLOCK 2>/dev/null; ip6tables -X TORJET_IPV6BLOCK 2>/dev/null
ip6tables -D FORWARD -j TORJET_IPV6FWD 2>/dev/null; ip6tables -F TORJET_IPV6FWD 2>/dev/null; ip6tables -X TORJET_IPV6FWD 2>/dev/null

pkill -INT -u torjet-tor 2>/dev/null || true
sleep 1
pkill -KILL -u torjet-tor 2>/dev/null || true
rm -rf /run/torjet /opt/torjet
rmdir /sys/fs/cgroup/torjet-tunnel /sys/fs/cgroup/torjet-bypass 2>/dev/null || true

if [[ " $* " == *" --purge "* ]]; then
  rm -rf /etc/torjet /var/lib/torjet /var/log/torjet
  userdel torjet-tor 2>/dev/null || true
  groupdel torjet 2>/dev/null || true
fi
echo "done. If /etc/resolv.conf still says 'nameserver 127.0.0.1', restore your resolver."
