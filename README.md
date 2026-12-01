# ubox

`ubox` is a TLS 1.3 reverse tunnel with a local SOCKS5 portal on the entry host
and an embedded sing-box runtime on the exit host.

The entry accepts SOCKS5 CONNECT and UDP ASSOCIATE. Application traffic uses a
long-lived TLS connection multiplexed by yamux. UDP has two compatible carriers:
the original SOCKS5 datagram framing over yamux, and an authenticated native UDP
carrier negotiated from the same TLS session. `udp_transport: auto` tries the
native carrier and falls back to the yamux carrier when negotiation fails.
ubox does not start a sing-box inbound or expose an additional sing-box port.

The exit builds a sing-box Router in the same process. Both endpoints are JSON.
The exit config supplies only the outbound declarations and the two tags ubox
needs:

- `application_outbound` is the Route final outbound for SOCKS application
  traffic.
- `tunnel_outbound` is used only to dial the entry's TLS endpoint.

Route rules and inbound metadata are created by ubox. Application connections
are passed through `Router.RouteConnectionEx` and
`Router.RoutePacketConnectionEx`; ubox does not call an application outbound
directly and bypass the Router.

## Configuration

Configuration is strict JSON. YAML, unknown fields, duplicate fields, and
trailing JSON values are rejected. Durations must be JSON strings such as
`"50ms"` or `"2m"`. `${UPPERCASE_NAME}` is expanded inside string values after
JSON parsing, so quotes, backslashes, or other characters in environment values
cannot corrupt the document.

Entry example:

```json
{
  "role": "entry",
  "listen": "127.0.0.1:1080",
  "tunnel_listen": "0.0.0.0:8443",
  "tls": {
    "cert_file": "/etc/ubox/tls.crt",
    "key_file": "/etc/ubox/tls.key",
    "peer_spki_pin": "ENTRY_TRUSTS_THIS_EXIT_CERTIFICATE_PIN"
  },
  "token_env": "TUNNEL_TOKEN",
  "deny_private": true
}
```

Exit example:

```json
{
  "role": "exit",
  "server": "entry.example.net:8443",
  "application_outbound": "direct",
  "tunnel_outbound": "ss-hk",
  "outbounds": [
    {
      "type": "shadowsocks",
      "tag": "ss-hk",
      "server": "203.0.113.1",
      "server_port": 1813,
      "method": "aes-256-gcm",
      "password": "${SS_PASSWORD}",
      "udp_over_tcp": {
        "enabled": true,
        "version": 2
      }
    },
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "tls": {
    "cert_file": "/etc/ubox/tls.crt",
    "key_file": "/etc/ubox/tls.key",
    "peer_spki_pin": "EXIT_TRUSTS_THIS_ENTRY_CERTIFICATE_PIN"
  },
  "token_env": "TUNNEL_TOKEN",
  "deny_private": true
}
```

The entry must not define `outbounds`, `application_outbound`, or
`tunnel_outbound`. The exit must define all three. Every outbound needs a
non-empty unique `tag`. `application_outbound` must support UDP and
`tunnel_outbound` must support TCP.

For Shadowsocks and SOCKS outbounds, `udp_over_tcp` is accepted only as:

```json
{"enabled": true, "version": 2}
```

The old `inbounds`, `route`, `sing_box`, `config_file`,
`server_dial_socks5`, and `dial_socks5` fields are unknown and are rejected.

## UDP behavior

SOCKS5 UDP ASSOCIATE remains the client interface.

`udp_transport: tcp` keeps the original SOCKS5 UDP framing over a long-lived
yamux stream. Datagrams are length-prefixed, queued per association, and sent by
an independent writer. Datagrams beyond the queue limits or maximum queue age
are dropped.

`udp_transport: auto` negotiates the authenticated native UDP carrier over the
existing TLS control session. Entry and exit derive directional AES-GCM keys
from TLS exporter material and use a replay window, target generations,
1200-byte packets by default, and whole-datagram fragment reassembly. If native
setup fails, the association falls back to the yamux path. Both roles must use
`auto`.

Each association has a bounded queue with a single writer. Existing frames are
batched into one stream write without waiting to create a batch. Packets are
dropped when a queue limit is reached or their maximum queue age expires.

Destination resolution is cached per association. Pure IP destinations are
validated once. Domain results are cached for `udp_resolve_cache_ttl`, and the
private-address policy is applied to every resolved destination, including
cached results. An idle carrier packet preserves the outbound NAT mapping.

UDP is best effort. ubox does not retransmit UDP. A real symmetric NAT upstream
cannot be made cone NAT by this software; use a fixed public UDP exit or relay
when the application requires a stable public mapping.

| Key | Default | Meaning |
| --- | ---: | --- |
| `max_sessions` | `2` | TLS/yamux sessions in the entry pool, `1..4` |
| `max_streams` | `4096` | Concurrent streams permitted on an exit session |
| `idle_timeout` | `2m` | UDP association and idle stream timeout |
| `connect_timeout` | `10s` | Tunnel and Router handshake timeout |
| `udp_queue_packets` | `32` | Maximum frames queued per association |
| `udp_queue_bytes` | `65536` | Maximum queued frame bytes |
| `udp_max_queue_age` | `50ms` | Maximum age before a queued frame is dropped |
| `udp_resolve_cache_ttl` | `60s` | Domain resolution cache lifetime |
| `udp_keepalive` | `20s` | Idle NAT mapping keepalive interval |
| `udp_datagram_max_age` | `500ms` | Reject stale native UDP datagrams |
| `udp_datagram_mtu` | `1200` | Native carrier packet size |
| `udp_transport` | `tcp` | `tcp` or `auto` |
| `metrics_listen` | empty | Optional metrics listener |

## Commands

```sh
return-tunnel check -config /etc/ubox/return-tunnel.json
return-tunnel doctor -config /etc/ubox/return-tunnel.json
return-tunnel run -config /etc/ubox/return-tunnel.json
```

`check` validates strict JSON, role-specific fields, outbound declarations,
tag references, outbound network capabilities, and starts the embedded
sing-box runtime once for validation.

## Build

```sh
gofmt -w cmd internal
go test ./...
go vet ./...

GOOS=linux GOARCH=amd64 go build -trimpath -o build/return-tunnel-linux-amd64 ./cmd/return-tunnel
GOOS=linux GOARCH=arm64 go build -trimpath -o build/return-tunnel-linux-arm64 ./cmd/return-tunnel
```

Set `TUNNEL_TOKEN` or the environment variable named by `token_env`.
`peer_spki_pin` is the SHA-256 hex digest of the peer certificate's DER
SubjectPublicKeyInfo. Do not commit credentials, tokens, certificates, or
private keys.

## Metrics

When `metrics_listen` is set, Prometheus text is available at `/metrics` and a
health response at `/healthz`. UDP metrics include active associations, packet
and byte counters for both carriers, queue depth and dwell, stream write-block
time, resolution cache hits and misses, and drop reasons. Bind this listener to
loopback unless a firewall restricts access.

## Rollout

Run the new binary and JSON config on alternate ports and systemd units first.
Keep the previous binary and its configuration for rollback. During shadow
testing, verify that the exit's `tunnel_outbound` reaches the entry and that a
SOCKS5 UDP ASSOCIATE can exchange packets with a fixed echo server. Test
`udp_transport: tcp` first, then enable `auto` on both endpoints and confirm
native metrics before switching the client's SOCKS port.
