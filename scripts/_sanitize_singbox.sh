#!/bin/bash
set +e

for file in \
  /etc/sing-box/config.json \
  /etc/hostb-ss/config.json \
  /etc/return-tunnel/sing-box-ss.json; do
  if [ ! -f "$file" ]; then
    continue
  fi
  echo "FILE:$file"
  python3 - "$file" <<'PY'
import json
import sys

sensitive = {
    "password", "uuid", "token", "private_key", "public_key",
    "pre_shared_key", "psk", "short_id", "auth", "auth_str",
}

def clean(value):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key.lower() in sensitive:
                result[key] = "<redacted>"
            else:
                result[key] = clean(item)
        return result
    if isinstance(value, list):
        return [clean(item) for item in value]
    return value

with open(sys.argv[1], encoding="utf-8") as source:
    print(json.dumps(clean(json.load(source)), indent=2, ensure_ascii=False))
PY
done
