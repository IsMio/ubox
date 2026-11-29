# ubox

Reverse TLS 1.3 tunnel with a local SOCKS5 portal on the entry host and a target
connector on the exit host. TCP, SOCKS5 CONNECT, SOCKS5 UDP ASSOCIATE, and a
lower-latency native UDP carrier are supported.

The exit dials the entry over TLS. It can load an existing sing-box client JSON
with `sing_box.config_file`. TCP application traffic, SOCKS5 UDP, and native UDP
application traffic use the configuration's default outbound. Set
`sing_box.tunnel_outbound` to a tag to send the host-to-host TLS connection and
native UDP carrier through a different outbound. When it is empty, the tunnel
uses the default outbound for backward compatibility. ubox embeds sing-box on
the exit, so no separate sing-box process, inbound listener, or SOCKS entry is
required. Only `outbounds` and the route final selection are used: ubox invokes
the selected outbounds directly and does not evaluate sing-box route rules.

The legacy `server_dial_socks5` and `dial_socks5` fields remain available when
`sing_box` is not configured. `server_dial_socks5` places the host-to-host TLS
connection and native UDP carrier behind a Shadowsocks or SOCKS5 egress, while
`dial_socks5` sends application traffic through another SOCKS5 proxy. The
fields are mutually exclusive with `sing_box`.

## UDP paths

`udp_transport: tcp` keeps the original SOCKS5 UDP framing over a long-lived
yamux stream. Its wire format and SOCKS5 interface are compatible with older
clients. Datagrams are queued per association, stale packets are discarded, and
independent writer goroutines prevent one congested association from blocking
the SOCKS portal.

`udp_transport: auto` negotiates an authenticated UDP data channel over the
existing TLS control connection. The entry and exit derive directional AES-GCM
keys from TLS exporter material and use a replay window, target generations,
1200-byte packets, and whole-datagram fragment reassembly. If setup fails, the
association falls back to the TCP path. The entry returns a successful SOCKS5
UDP ASSOCIATE reply only after the selected native or TCP association is ready,
so early application packets are not sent before the data path exists. Both
roles must enable `auto`.

If a Shadowsocks or SOCKS5 middle hop does not forward UDP, add an exact UDP
direct route for the tunnel endpoint. A broad UDP bypass defeats the proxy
policy; restrict the rule to the tunnel host and carrier port. For example:

```text
ip_cidr: ["ENTRY_PUBLIC_IP/32"]
port: [18443]
network: udp
```

Native UDP carries the exit-to-entry host path directly. When that path has
materially higher RTT than the proxied TCP path, keep `udp_transport: tcp`;
choosing a UDP carrier cannot improve a slower public path.

UDP remains best effort. Nothing is retransmitted. A genuinely symmetric NAT on
the exit network still maps each destination to a different public port; this
software cannot remove that property. The exit reuses one UDP socket per
association and sends idle keepalives to preserve cone NAT mappings.

## Configuration

The defaults are:

| Key | Default | Meaning |
| --- | ---: | --- |
| `udp_queue_packets` | `32` | Maximum queued datagrams per association |
| `udp_queue_bytes` | `65536` | Maximum queued payload bytes |
| `udp_max_queue_age` | `50ms` | Drop a queued datagram after this age |
| `udp_resolve_cache_ttl` | `60s` | Domain resolution cache lifetime |
| `udp_keepalive` | `20s` | Idle NAT mapping keepalive interval |
| `udp_datagram_max_age` | `500ms` | Reject stale native UDP datagrams |
| `udp_datagram_mtu` | `1200` | Native carrier packet size |
| `udp_transport` | `tcp` | `tcp` or `auto` |
| `metrics_listen` | empty | Optional listener such as `127.0.0.1:9100` |

Invalid UDP settings reject startup. `deny_private` is applied after cached
resolution, so DNS caching cannot bypass the private-address check. `auto` uses
the native carrier when negotiation succeeds and the compatible TCP path
otherwise. Keep the default `tcp` until both endpoints have been validated in a
shadow deployment described in [deploy/README.md](deploy/README.md).

Example exit configuration:

```yaml
role: exit
server: tunnel.example.net:8443
server_dial_socks5: ""
dial_socks5: ""
sing_box:
  config_file: /etc/return-tunnel/sing-box.json
  tunnel_outbound: ss-hk
```

The referenced file is a normal sing-box client JSON. It must define the
outbounds and route final selection but must not define `inbounds`. The
`sing_box` block is accepted only on the exit role. `tunnel_outbound` must
match an outbound tag in that file; omit it to use `route.final` for both the
tunnel and application traffic.

## Build

```sh
gofmt -w cmd internal
go vet ./...
```

Build for an ARM64 exit and AMD64 entry:

```sh
GOOS=linux GOARCH=arm64 go build -o build/return-tunnel-linux-arm64 ./cmd/return-tunnel
GOOS=linux GOARCH=amd64 go build -o build/return-tunnel-linux-amd64 ./cmd/return-tunnel
```

The example configs contain all supported keys. Set the token through
`TUNNEL_TOKEN` or another configured environment variable. `peer_spki_pin` is the
SHA-256 hex digest of the peer certificate's DER SubjectPublicKeyInfo. Do not
commit credentials, tokens, certificates, or private keys.

## Metrics

When `metrics_listen` is set, Prometheus text metrics are available at
`/metrics` and a liveness response at `/healthz`. Metrics include active
associations, packet and byte counters, queue depth and dwell histograms,
carrier write-block time, resolver hits and misses, native UDP counters, and
drop reasons. Bind the listener to loopback unless a firewall restricts access.

## Rollback

Run a new version on separate ports and systemd units first. Keep the old binary,
configuration, certificate material, and service running. To roll back, stop
only the shadow unit and restore the client to the old SOCKS port. For UDP
carrier issues, set `udp_transport: tcp` on both shadow roles before restarting
them; the old SOCKS5 and yamux data path remains available.
