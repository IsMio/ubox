#!/bin/bash
set -eu

cert=${1:?certificate path required}
openssl x509 -in "$cert" -pubkey -noout |
  openssl pkey -pubin -outform DER |
  sha256sum |
  cut -d' ' -f1
