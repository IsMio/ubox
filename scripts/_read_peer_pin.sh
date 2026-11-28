#!/bin/bash
set -eu

config=${1:?config path required}
awk '/^[[:space:]]+peer_spki_pin:/ {print $2}' "$config"
