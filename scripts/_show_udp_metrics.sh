#!/bin/bash
set -eu

port=${1:-19091}
curl --fail --silent --show-error "http://127.0.0.1:${port}/metrics" |
  grep -E \
    'return_tunnel_(udp|native)|return_tunnel_native'
