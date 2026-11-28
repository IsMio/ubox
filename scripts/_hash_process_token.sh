#!/bin/bash
set -eu

pid=${1:?pid required}
tr '\0' '\n' </proc/"$pid"/environ |
  sed -n 's/^TUNNEL_TOKEN=//p' |
  head -n 1 |
  tr -d '\n' |
  sha256sum |
  cut -d' ' -f1
