#!/usr/bin/env python3
"""Send STUN binding requests directly or through SOCKS5 UDP ASSOCIATE."""

import argparse
import json
import os
import socket
import struct
import time

MAGIC_COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
BINDING_SUCCESS = 0x0101
XOR_MAPPED_ADDRESS = 0x0020
MAPPED_ADDRESS = 0x0001


def stun_request():
    transaction_id = os.urandom(12)
    packet = struct.pack(
        "!HHI12s", BINDING_REQUEST, 0, MAGIC_COOKIE, transaction_id
    )
    return packet, transaction_id


def mapped_address(packet, transaction_id):
    if len(packet) < 20:
        raise ValueError("short STUN response")
    message_type, length, cookie, returned_id = struct.unpack(
        "!HHI12s", packet[:20]
    )
    if message_type != BINDING_SUCCESS:
        raise ValueError(f"unexpected STUN message type: 0x{message_type:04x}")
    if cookie != MAGIC_COOKIE or returned_id != transaction_id:
        raise ValueError("STUN transaction mismatch")

    offset = 20
    end = min(len(packet), offset + length)
    while offset + 4 <= end:
        attribute_type, attribute_length = struct.unpack(
            "!HH", packet[offset : offset + 4]
        )
        value_start = offset + 4
        value_end = value_start + attribute_length
        if value_end > end:
            raise ValueError("truncated STUN attribute")
        value = packet[value_start:value_end]
        if attribute_type in (XOR_MAPPED_ADDRESS, MAPPED_ADDRESS) and len(value) >= 8:
            family = value[1]
            port = struct.unpack("!H", value[2:4])[0]
            raw_address = value[4:20] if family == 2 else value[4:8]
            if attribute_type == XOR_MAPPED_ADDRESS:
                port ^= MAGIC_COOKIE >> 16
                mask = struct.pack("!I", MAGIC_COOKIE) + transaction_id
                raw_address = bytes(
                    byte ^ mask[index] for index, byte in enumerate(raw_address)
                )
            if family == 1:
                return socket.inet_ntop(socket.AF_INET, raw_address), port
            if family == 2:
                return socket.inet_ntop(socket.AF_INET6, raw_address), port
        offset = (value_end + 3) & ~3
    raise ValueError("STUN response has no mapped address")


def resolved_udp_address(host, port):
    addresses = socket.getaddrinfo(
        host, port, socket.AF_UNSPEC, socket.SOCK_DGRAM
    )
    for address in addresses:
        if address[0] == socket.AF_INET:
            return address
    if not addresses:
        raise OSError(f"no UDP address found for {host}:{port}")
    return addresses[0]


def direct_probe_many(servers, timeout):
    first = resolved_udp_address(*servers[0])
    family, socktype, protocol = first[:3]
    results = []
    with socket.socket(family, socktype, protocol) as sock:
        sock.settimeout(timeout)
        for host, port in servers:
            candidate = resolved_udp_address(host, port)
            if candidate[0] != family:
                raise ValueError("all direct STUN targets must use the same address family")
            request, transaction_id = stun_request()
            started = time.monotonic()
            sock.sendto(request, candidate[4])
            response, _ = sock.recvfrom(65535)
            results.append(
                (
                    mapped_address(response, transaction_id),
                    time.monotonic() - started,
                )
            )
    return results


def read_exact(sock, length):
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("SOCKS5 connection closed")
        data += chunk
    return data


def read_socks_address(sock, address_type):
    if address_type == 1:
        raw = read_exact(sock, 4)
        host = socket.inet_ntop(socket.AF_INET, raw)
    elif address_type == 4:
        raw = read_exact(sock, 16)
        host = socket.inet_ntop(socket.AF_INET6, raw)
    elif address_type == 3:
        length = read_exact(sock, 1)[0]
        host = read_exact(sock, length).decode("ascii")
    else:
        raise ValueError(f"unsupported SOCKS5 address type: {address_type}")
    port = struct.unpack("!H", read_exact(sock, 2))[0]
    return host, port


def parse_udp_datagram(packet):
    if len(packet) < 4 or packet[:2] != b"\x00\x00" or packet[2] != 0:
        raise ValueError("invalid SOCKS5 UDP response header")
    address_type = packet[3]
    offset = 4
    if address_type == 1:
        offset += 4
    elif address_type == 4:
        offset += 16
    elif address_type == 3:
        if offset >= len(packet):
            raise ValueError("truncated SOCKS5 UDP response")
        offset += 1 + packet[offset]
    else:
        raise ValueError(f"unsupported SOCKS5 UDP address type: {address_type}")
    offset += 2
    if offset > len(packet):
        raise ValueError("truncated SOCKS5 UDP response")
    return packet[offset:]


def encode_domain(host, port):
    encoded = host.encode("ascii")
    if len(encoded) > 255:
        raise ValueError("SOCKS5 UDP domain is too long")
    return b"\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", port)


def socks_probe_many(proxy, servers, timeout):
    proxy_host, proxy_port = proxy.rsplit(":", 1)

    with socket.create_connection((proxy_host, int(proxy_port)), timeout) as control:
        control.settimeout(timeout)
        control.sendall(b"\x05\x01\x00")
        if read_exact(control, 2) != b"\x05\x00":
            raise ValueError("SOCKS5 no-auth method rejected")

        control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = read_exact(control, 4)
        if reply[0] != 5 or reply[1] != 0:
            raise ValueError(f"SOCKS5 UDP ASSOCIATE failed: {reply[1]}")
        relay_host, relay_port = read_socks_address(control, reply[3])
        if relay_host in ("0.0.0.0", "::"):
            relay_host = control.getpeername()[0]

        family, socktype, protocol, _, relay_address = socket.getaddrinfo(
            relay_host, relay_port, socket.AF_UNSPEC, socket.SOCK_DGRAM
        )[0]
        results = []
        with socket.socket(family, socktype, protocol) as data:
            data.settimeout(timeout)
            for host, port in servers:
                request, transaction_id = stun_request()
                packet = b"\x00\x00\x00" + encode_domain(host, port) + request
                started = time.monotonic()
                data.sendto(packet, relay_address)
                response, _ = data.recvfrom(65535)
                results.append(
                    (
                        mapped_address(parse_udp_datagram(response), transaction_id),
                        time.monotonic() - started,
                    )
                )
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "servers",
        nargs="+",
        metavar="host:port",
        help="one or more STUN servers; all targets share one local UDP socket",
    )
    parser.add_argument("--proxy", help="SOCKS5 proxy host:port")
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()
    servers = []
    for server in args.servers:
        host, port_text = server.rsplit(":", 1)
        servers.append((host, int(port_text)))

    if args.proxy:
        results = socks_probe_many(args.proxy, servers, args.timeout)
        transport = "socks5-udp"
    else:
        results = direct_probe_many(servers, args.timeout)
        transport = "direct-udp"
    for (host, port), ((mapped_host, mapped_port), elapsed) in zip(servers, results):
        print(
            json.dumps(
                {
                    "transport": transport,
                    "server": f"{host}:{port}",
                    "mapped": f"{mapped_host}:{mapped_port}",
                    "latency_ms": round(elapsed * 1000, 1),
                },
                separators=(",", ":"),
            )
        )


if __name__ == "__main__":
    main()
