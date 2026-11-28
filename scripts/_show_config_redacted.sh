#!/bin/bash
set -eu

config=${1:?config path required}
sed -E 's/(token[^:]*:[[:space:]]*).*/\1REDACTED/I; s/(password[^:]*:[[:space:]]*).*/\1REDACTED/I; s/(secret[^:]*:[[:space:]]*).*/\1REDACTED/I' "$config"
