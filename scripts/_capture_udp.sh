#!/bin/bash
set -eu

seconds=${1:-12}
output=${2:-/tmp/tunnel-udp-capture.txt}

timeout "$seconds" tcpdump -ni any -tttt -vv \
  'udp and (port 18443 or port 8388 or port 11080)' \
  >"$output" 2>&1
echo "$output"
