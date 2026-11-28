#!/bin/bash
set +e

echo "units"
for unit in return-tunnel-udp-v2-entry.service return-tunnel-udp-v2-exit.service; do
  if systemctl is-active --quiet "$unit"; then
    systemctl cat "$unit"
  fi
done

echo "config files"
find /etc/return-tunnel /root -maxdepth 2 -type f \
  \( -name '*tunnel*.yaml' -o -name 'entry.yaml' -o -name 'exit.yaml' \) \
  -printf '%p %m %s\n'

echo "recent logs"
journalctl -u return-tunnel-udp-v2-entry.service \
  -u return-tunnel-udp-v2-exit.service \
  --since '15 minutes ago' --no-pager -n 80
