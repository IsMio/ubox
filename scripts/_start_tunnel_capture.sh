#!/bin/bash
set -eu

port=${1:?port required}
out=${2:?output path required}
rm -f "$out" "${out}.log" "${out}.pid"
nohup timeout 20 tcpdump -ni any -s 0 -w "$out" "tcp port $port" \
  >"${out}.log" 2>&1 &
echo $! >"${out}.pid"
