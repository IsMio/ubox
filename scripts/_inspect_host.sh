#!/bin/bash
set +e

hostname
echo "services"
systemctl is-active \
  return-tunnel-udp-v2-entry.service \
  return-tunnel-udp-v2-exit.service \
  udp-echo-v2.service \
  hostb-ss.service 2>&1

echo "listeners"
ss -lntup | grep -E ':(11080|18443|9999|1080|8443|8388)\b'

echo "config allowlist"
for file in /etc/return-tunnel/*.yaml; do
  echo "FILE:$file"
  grep -E '^(role|listen|server|socks|udp_|deny_|metrics_|max_sessions|server_dial_socks5|dial_socks5):' "$file"
done

echo "unit summary"
systemctl show return-tunnel-udp-v2-entry.service \
  -p FragmentPath -p ExecMainStartTimestamp -p MainPID
systemctl show return-tunnel-udp-v2-exit.service \
  -p FragmentPath -p ExecMainStartTimestamp -p MainPID
