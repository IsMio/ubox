# ubox

`ubox` is a TLS 1.3 reverse tunnel runs on other proctols.

## Configuration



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


 UDP example:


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
SubjectPublicKeyInfo.


## License
This project is licensed under the MIT License.