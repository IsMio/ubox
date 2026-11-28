#!/bin/bash
set -euo pipefail

config=/etc/return-tunnel/sing-box-ss.json
backup=${config}.bak-native-udp-carrier-20261129

if [[ ! -e $backup ]]; then
  cp -a "$config" "$backup"
fi

python3 - "$config" <<'PY'
import json
import os
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as source:
    config = json.load(source)

rule = {
    "type": "default",
    "network": "udp",
    "ip_cidr": ["216.236.6.149/32"],
    "port": [18443],
    "outbound": "direct",
}
rules = config.setdefault("route", {}).setdefault("rules", [])
if not any(
    item.get("network") == "udp"
    and item.get("outbound") == "direct"
    and "216.236.6.149/32" in item.get("ip_cidr", [])
    and 18443 in item.get("port", [])
    for item in rules
):
    rules.insert(0, rule)

temporary = path + ".tmp"
with open(temporary, "w", encoding="utf-8") as target:
    json.dump(config, target, indent=2)
    target.write("\n")
os.chmod(temporary, 0o640)
os.replace(temporary, path)
PY

chown root:return-tunnel "$config"
/usr/bin/sing-box check -c "$config"
systemctl restart sing-box-ss.service
systemctl is-active --quiet sing-box-ss.service
echo "hosta UDP carrier route enabled; backup=$backup"
