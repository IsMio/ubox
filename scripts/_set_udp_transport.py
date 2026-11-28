#!/usr/bin/env python3
"""Set udp_transport in one shadow YAML file and restart its service."""

from __future__ import annotations

import pathlib
import subprocess
import sys


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: _set_udp_transport.py CONFIG tcp|auto")

    path = pathlib.Path(sys.argv[1])
    transport = sys.argv[2]
    if transport not in {"tcp", "auto"}:
        raise SystemExit("transport must be tcp or auto")

    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    matches = 0
    for index, line in enumerate(lines):
        if line.startswith("udp_transport:"):
            lines[index] = f"udp_transport: {transport}\n"
            matches += 1
    if matches != 1:
        raise SystemExit(f"expected one udp_transport line, found {matches}")

    path.write_text("".join(lines), encoding="utf-8")
    print(f"{path}: udp_transport={transport}")

    role = "exit" if "role: exit" in path.read_text(encoding="utf-8") else "entry"
    unit = f"return-tunnel-udp-v2-{role}.service"
    subprocess.run(["systemctl", "restart", unit], check=True)
    subprocess.run(["systemctl", "is-active", unit], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
