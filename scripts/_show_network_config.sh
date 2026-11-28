#!/bin/bash
set +e

echo "v2 config"
for file in /etc/return-tunnel-udp-v2/*.yaml; do
  echo "FILE:$file"
  sed -E 's/^([[:space:]]*(token|key|password|secret):).*/\1 <redacted>/' "$file"
done

echo "env names"
for file in /etc/return-tunnel-udp-v2/*.env; do
  echo "FILE:$file"
  sed -E 's/=.*/=<redacted>/' "$file"
done

echo "sing-box units"
systemctl list-unit-files | grep -E 'sing-box|hostb-ss'

echo "sing-box config paths"
for file in /etc/sing-box/config.json /etc/hostb-ss/config.json; do
  if [ -f "$file" ]; then
    echo "FILE:$file"
    sed -E \
      -e 's/("(password|uuid|token|private_key|public_key|method)"[[:space:]]*:[[:space:]]*)"[^"]*"/\1"<redacted>"/Ig' \
      -e 's#("(server|server_port|local_address|local_port|listen|listen_port|tag|type|domain_strategy|udp_relay_mode|udp_over_tcp|udp_fragment|sniff)"[[:space:]]*:[[:space:]]*)[^,}]+#\1<redacted>#Ig' \
      "$file"
  fi
done

echo "sing-box logs"
for unit in sing-box.service sing-box-ss.service hostb-ss.service; do
  if systemctl is-active --quiet "$unit"; then
    journalctl -u "$unit" --since '30 minutes ago' --no-pager -n 100
  fi
done
