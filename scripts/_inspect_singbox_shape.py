#!/usr/bin/env python3
"""Print non-secret sing-box listener and routing fields."""

from __future__ import annotations

import json
import sys


INBOUND_KEYS = {
    "type",
    "tag",
    "listen",
    "listen_port",
    "network",
    "udp",
}
OUTBOUND_KEYS = {"type", "tag", "server", "server_port"}


def select_fields(items: list[dict], keys: set[str]) -> list[dict]:
    return [
        {key: value for key, value in item.items() if key in keys}
        for item in items
    ]


for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as source:
        config = json.load(source)
    shape = {
        "path": path,
        "inbounds": select_fields(config.get("inbounds", []), INBOUND_KEYS),
        "outbounds": select_fields(config.get("outbounds", []), OUTBOUND_KEYS),
        "rules": config.get("route", {}).get("rules", []),
        "final": config.get("route", {}).get("final"),
    }
    print(json.dumps(shape, indent=2))
