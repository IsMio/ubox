#!/bin/bash
set -u

echo "proxy_connect=start"
log=/tmp/openssl-tunnel-handshake.log
: >"$log"
timeout -k 2 12 openssl s_client \
  -connect 216.236.6.149:18443 \
  -cert /etc/return-tunnel-udp-v2/tls.crt \
  -key /etc/return-tunnel-udp-v2/tls.key \
  -tls1_3 \
  -alpn return-tunnel/1 \
  -servername hostb-entry.return-tunnel.test \
  -state \
  </dev/null >"$log" 2>&1
rc=$?
echo "proxy_connect_rc=$rc"
cat "$log"
