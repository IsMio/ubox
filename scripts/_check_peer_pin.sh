#!/bin/bash
set -eu

cert=${1:?certificate path required}
config=${2:?config path required}
actual=$(openssl x509 -in "$cert" -pubkey -noout |
  openssl pkey -pubin -outform DER |
  sha256sum |
  cut -d' ' -f1)
configured=$(awk '/^[[:space:]]+peer_spki_pin:/ {print $2}' "$config")
if [ "$actual" = "$configured" ]; then
  echo "peer_pin_match=true"
else
  echo "peer_pin_match=false"
fi
