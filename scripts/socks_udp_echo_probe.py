#!/usr/bin/env python3
"""Send sequence-tagged UDP payloads directly or through SOCKS5 UDP."""

from __future__ import annotations

import argparse
import json
import socket
import struct
import time


def read_exact(sock: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("SOCKS5 control connection closed")
        data += chunk
    return data


def read_address(sock: socket.socket, address_type: int) -> tuple[str, int]:
    if address_type == 1:
        host = socket.inet_ntop(socket.AF_INET, read_exact(sock, 4))
    elif address_type == 4:
        host = socket.inet_ntop(socket.AF_INET6, read_exact(sock, 16))
    elif address_type == 3:
        host = read_exact(sock, read_exact(sock, 1)[0]).decode("ascii")
    else:
        raise ValueError(f"unsupported address type {address_type}")
    port = struct.unpack("!H", read_exact(sock, 2))[0]
    return host, port


def encode_address(host: str, port: int) -> bytes:
    try:
        address = socket.inet_pton(socket.AF_INET, host)
        return b"\x01" + address + struct.pack("!H", port)
    except OSError:
        address = host.encode("ascii")
        if len(address) > 255:
            raise ValueError("domain is too long")
        return b"\x03" + bytes([len(address)]) + address + struct.pack("!H", port)


def parse_datagram(packet: bytes) -> bytes:
    if len(packet) < 4 or packet[:3] != b"\x00\x00\x00":
        raise ValueError("invalid SOCKS5 UDP response")
    address_type = packet[3]
    offset = 4
    if address_type == 1:
        offset += 4
    elif address_type == 4:
        offset += 16
    elif address_type == 3:
        offset += 1 + packet[offset]
    else:
        raise ValueError(f"unsupported address type {address_type}")
    return packet[offset + 2 :]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("target", help="host:port")
    parser.add_argument(
        "--proxy",
        help="SOCKS5 proxy host:port; omit for a direct UDP probe",
    )
    parser.add_argument("--packets", type=int, default=20)
    parser.add_argument("--interval", type=float, default=0.05)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--payload-size", type=int, default=64)
    args = parser.parse_args()

    target_host, target_port_text = args.target.rsplit(":", 1)
    target_port = int(target_port_text)
    sent: dict[int, tuple[bytes, float]] = {}
    latencies: list[float] = []
    invalid = 0

    control = None
    family, socktype, protocol, _, destination = socket.getaddrinfo(
        target_host, target_port, socket.AF_UNSPEC, socket.SOCK_DGRAM
    )[0]
    if args.proxy:
        proxy_host, proxy_port_text = args.proxy.rsplit(":", 1)
        control = socket.create_connection(
            (proxy_host, int(proxy_port_text)), args.timeout
        )
        control.settimeout(args.timeout)
        control.sendall(b"\x05\x01\x00")
        if read_exact(control, 2) != b"\x05\x00":
            control.close()
            raise RuntimeError("SOCKS5 no-auth negotiation failed")
        control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = read_exact(control, 4)
        if reply[:2] != b"\x05\x00":
            control.close()
            raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {reply[1]}")
        relay_host, relay_port = read_address(control, reply[3])
        if relay_host in ("0.0.0.0", "::"):
            relay_host = control.getpeername()[0]
        family, socktype, protocol, _, destination = socket.getaddrinfo(
            relay_host, relay_port, socket.AF_UNSPEC, socket.SOCK_DGRAM
        )[0]
        prefix = b"\x00\x00\x00" + encode_address(target_host, target_port)
    else:
        prefix = b""

    try:
        with socket.socket(family, socktype, protocol) as data:
            data.settimeout(0.05)
            for sequence in range(args.packets):
                payload = struct.pack("!Qd", sequence, time.monotonic())
                payload += bytes((sequence + index) & 0xFF for index in range(
                    max(0, args.payload_size - len(payload))
                ))
                sent[sequence] = (payload, time.monotonic())
                data.sendto(prefix + payload, destination)
                time.sleep(args.interval)

            deadline = time.monotonic() + args.timeout
            while sent and time.monotonic() < deadline:
                try:
                    packet, _ = data.recvfrom(65535)
                except socket.timeout:
                    continue
                try:
                    payload = parse_datagram(packet) if args.proxy else packet
                    sequence = struct.unpack("!Q", payload[:8])[0]
                except (ValueError, IndexError, struct.error):
                    invalid += 1
                    continue
                original = sent.pop(sequence, None)
                if original is None or payload != original[0]:
                    invalid += 1
                    continue
                latencies.append((time.monotonic() - original[1]) * 1000)
    finally:
        if control is not None:
            control.close()

    latencies.sort()

    def percentile(value: float) -> float | None:
        if not latencies:
            return None
        index = min(len(latencies) - 1, round((len(latencies) - 1) * value))
        return round(latencies[index], 2)

    print(json.dumps({
        "transport": "socks5-udp" if args.proxy else "direct-udp",
        "target": args.target,
        "sent": args.packets,
        "received": len(latencies),
        "lost": args.packets - len(latencies),
        "invalid": invalid,
        "p50_ms": percentile(0.50),
        "p95_ms": percentile(0.95),
        "p99_ms": percentile(0.99),
    }, separators=(",", ":")))


if __name__ == "__main__":
    main()
