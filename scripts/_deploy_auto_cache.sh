#!/usr/bin/env bash
set -euo pipefail

target=/usr/local/bin/return-tunnel-udp-v2
backup=${target}.bak-auto-cache-20261129

if [[ ! -e "${backup}" ]]; then
  cp -a "${target}" "${backup}"
fi
install -m 0755 /tmp/return-tunnel-udp-v2-auto-cache "${target}"
rm -f /tmp/return-tunnel-udp-v2-auto-cache

if systemctl cat return-tunnel-udp-v2-entry.service >/dev/null 2>&1; then
  unit=return-tunnel-udp-v2-entry.service
elif systemctl cat return-tunnel-udp-v2-exit.service >/dev/null 2>&1; then
  unit=return-tunnel-udp-v2-exit.service
else
  echo "shadow service unit not found" >&2
  exit 1
fi

systemctl restart "${unit}"
sleep 2
systemctl is-active "${unit}"
systemctl show "${unit}" -p MainPID -p ExecMainStartTimestamp --no-pager
