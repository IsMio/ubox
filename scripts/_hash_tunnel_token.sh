#!/bin/bash
set -eu

env_file=${1:?environment file required}
set -a
# shellcheck disable=SC1090
source "$env_file"
set +a
test -n "${TUNNEL_TOKEN:-}"
printf %s "$TUNNEL_TOKEN" | sha256sum | cut -d' ' -f1
