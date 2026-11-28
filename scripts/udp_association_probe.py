#!/usr/bin/env python3
"""Exercise one persistent UDP association with concurrent STUN transactions."""

import argparse
import collections
import json
import select
import socket
import statistics
import sys
import time

from udp_stun_probe import (
    encode_domain,
    mapped_address,
    parse_udp_datagram,
    read_exact,
    read_socks_address,
    resolved_udp_address,
    stun_request,
)


def parse_servers(values):
    servers = []
    for value in values:
        host, port_text = value.rsplit(":", 1)
        servers.append((host, int(port_text)))
    return servers


def resolve_servers(servers):
    resolved = []
    for host, port in servers:
        family, _, _, _, address = resolved_udp_address(host, port)
        resolved.append((host, port, family, address))
    if len({item[2] for item in resolved}) != 1:
        raise ValueError("all targets must use the same address family")
    return resolved


def open_socks_association(proxy, family, timeout):
    proxy_host, proxy_port = proxy.rsplit(":", 1)
    control = socket.create_connection((proxy_host, int(proxy_port)), timeout)
    control.settimeout(timeout)
    control.sendall(b"\x05\x01\x00")
    if read_exact(control, 2) != b"\x05\x00":
        control.close()
        raise ValueError("SOCKS5 no-auth method rejected")
    control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    reply = read_exact(control, 4)
    if reply[0] != 5 or reply[1] != 0:
        control.close()
        raise ValueError(f"SOCKS5 UDP ASSOCIATE failed: {reply[1]}")
    relay_host, relay_port = read_socks_address(control, reply[3])
    if relay_host in ("0.0.0.0", "::"):
        relay_host = control.getpeername()[0]
    _, _, _, _, relay_address = socket.getaddrinfo(
        relay_host, relay_port, family, socket.SOCK_DGRAM
    )[0]
    data = socket.socket(family, socket.SOCK_DGRAM)
    data.setblocking(False)
    return control, data, relay_address


def percentile(sorted_values, fraction):
    if not sorted_values:
        return None
    index = min(len(sorted_values) - 1, round((len(sorted_values) - 1) * fraction))
    return sorted_values[index]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("servers", nargs="+", metavar="host:port")
    parser.add_argument("--proxy", help="SOCKS5 proxy host:port")
    parser.add_argument("--seconds", type=float, default=10.0)
    parser.add_argument("--rate", type=float, default=20.0)
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()
    if args.seconds <= 0 or args.rate <= 0:
        parser.error("--seconds and --rate must be positive")

    servers = parse_servers(args.servers)
    resolved = resolve_servers(servers)
    family = resolved[0][2]
    control = None
    data = socket.socket(family, socket.SOCK_DGRAM)
    data.setblocking(False)
    if args.proxy:
        control, data, relay_address = open_socks_association(
            args.proxy, family, args.timeout
        )
        transport = "socks5-udp"
    else:
        relay_address = None
        transport = "direct-udp"

    pending = {}
    latencies = []
    mappings = collections.defaultdict(set)
    errors = []
    sent = 0
    interval = 1.0 / args.rate
    send_until = time.monotonic() + args.seconds
    receive_until = send_until
    next_send = time.monotonic()

    try:
        while time.monotonic() < send_until or pending:
            now = time.monotonic()
            if now < send_until and now >= next_send:
                server_index = sent % len(resolved)
                host, port, _, address = resolved[server_index]
                request, transaction_id = stun_request()
                if args.proxy:
                    packet = b"\x00\x00\x00" + encode_domain(host, port) + request
                    destination = relay_address
                else:
                    packet = request
                    destination = address
                try:
                    data.sendto(packet, destination)
                except OSError as exc:
                    errors.append(f"send: {exc}")
                else:
                    pending[transaction_id] = (server_index, time.monotonic())
                    sent += 1
                next_send += interval

            wait = 0.0 if pending else max(0.0, min(send_until - time.monotonic(), interval))
            ready, _, _ = select.select([data], [], [], wait)
            if ready:
                try:
                    response, _ = data.recvfrom(65535)
                    if args.proxy:
                        response = parse_udp_datagram(response)
                    mapped = mapped_address(response, response[8:20])
                except (OSError, ValueError) as exc:
                    errors.append(f"receive: {exc}")
                else:
                    transaction_id = response[8:20]
                    transaction = pending.pop(transaction_id, None)
                    if transaction is None:
                        errors.append("unmatched response")
                    else:
                        server_index, started = transaction
                        latencies.append((time.monotonic() - started) * 1000)
                        mappings[server_index].add(mapped)
                        receive_until = max(receive_until, started + args.timeout)

            now = time.monotonic()
            if pending and now >= receive_until:
                for transaction_id in list(pending):
                    server_index, started = pending[transaction_id]
                    if now - started >= args.timeout:
                        pending.pop(transaction_id)
                        errors.append(f"timeout target={servers[server_index][0]}")
                receive_until = max(
                    (started + args.timeout for _, started in pending.values()),
                    default=now,
                )
    finally:
        data.close()
        if control is not None:
            control.close()

    ordered = sorted(latencies)
    all_mappings = {mapped for values in mappings.values() for mapped in values}
    result = {
        "transport": transport,
        "seconds": args.seconds,
        "rate": args.rate,
        "sent": sent,
        "received": len(latencies),
        "lost": sent - len(latencies),
        "errors": len(errors),
        "latency_ms": {
            "min": round(ordered[0], 1) if ordered else None,
            "median": round(statistics.median(ordered), 1) if ordered else None,
            "p95": round(percentile(ordered, 0.95), 1) if ordered else None,
            "p99": round(percentile(ordered, 0.99), 1) if ordered else None,
            "max": round(ordered[-1], 1) if ordered else None,
        },
        "mappings": {
            servers[index][0]: sorted(f"{host}:{port}" for host, port in values)
            for index, values in mappings.items()
        },
        "unique_mappings": sorted(f"{host}:{port}" for host, port in all_mappings),
        "sample_errors": errors[:5],
    }
    print(json.dumps(result, separators=(",", ":")))
    return 0 if latencies else 1


if __name__ == "__main__":
    sys.exit(main())
