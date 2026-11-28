#!/bin/bash
set -eu

out=${1:?output path required}
if [ -f "${out}.pid" ]; then
  kill "$(cat "${out}.pid")" 2>/dev/null || true
fi
if [ -f "$out" ]; then
  tcpdump -nn -r "$out" 2>/dev/null | head -n 80
else
  cat "${out}.log"
fi
