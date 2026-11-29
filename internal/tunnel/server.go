package tunnel

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/hashicorp/yamux"
)

func Run(cfg Config, log *slog.Logger) error {
	stopMetrics, err := startMetricsServer(cfg, log)
	if err != nil {
		return err
	}
	defer stopMetrics()
	if cfg.Role == "entry" {
		return runEntry(cfg, log)
	}
	sb, err := startSingBox(cfg, log)
	if err != nil {
		return err
	}
	if sb != nil {
		defer sb.Close()
	}
	return runExit(cfg, sb, log)
}
func runEntry(cfg Config, log *slog.Logger) error {
	tc, e := tlsConfig(cfg, true)
	if e != nil {
		return e
	}
	ln, e := net.Listen("tcp", cfg.TunnelListen)
	if e != nil {
		return e
	}
	defer ln.Close()
	portal, e := net.Listen("tcp", cfg.Listen)
	if e != nil {
		return e
	}
	defer portal.Close()
	var hub *nativeHub
	if cfg.UDPTransport == "auto" {
		udpBind, err := udpListenForTunnel(ln.Addr())
		if err != nil {
			return err
		}
		hub, err = startNativeHub(udpBind, cfg)
		if err != nil {
			log.Warn("native UDP carrier unavailable; using TCP fallback", "error", err)
			hub = nil
		} else {
			defer hub.Close()
			log.Info("native UDP carrier listening", "address", udpBind)
		}
	}
	log.Info("tunnel entry listening", "tunnel", ln.Addr().String(), "socks", portal.Addr().String())
	sessions := newSessionPool(cfg.MaxSessions)
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				log.Warn("tunnel accept stopped", "error", e)
				return
			}
			go func(raw net.Conn) {
				peer := raw.RemoteAddr().String()
				log.Debug("tunnel TCP connection accepted", "peer", peer)
				t := tls.Server(raw, tc)
				if err := t.Handshake(); err != nil {
					log.Warn("tunnel TLS handshake failed", "peer", peer, "error", err)
					raw.Close()
					return
				}
				state := t.ConnectionState()
				if state.NegotiatedProtocol != alpn {
					log.Warn(
						"tunnel ALPN negotiation failed",
						"peer", peer,
						"actual", state.NegotiatedProtocol,
						"expected", alpn,
					)
					t.Close()
					return
				}
				if err := appHandshake(t, tokenValue(cfg), true); err != nil {
					log.Warn("tunnel authentication handshake failed", "peer", peer, "error", err)
					t.Close()
					return
				}
				codec, err := newNativeDatagramCodec(t, true)
				if err != nil {
					log.Warn("native UDP session setup failed", "peer", peer, "error", err)
					t.Close()
					return
				}
				m, e := yamux.Server(t, yamux.DefaultConfig())
				if e != nil {
					log.Warn("yamux server setup failed", "peer", peer, "error", e)
					t.Close()
					return
				}
				session := sessions.add(m, codec)
				if session == nil {
					log.Warn("tunnel session limit reached", "peer", peer, "max_sessions", cfg.MaxSessions)
					m.Close()
					return
				}
				log.Info(
					"tunnel session established",
					"peer", peer,
					"native_cid", codec.cid,
					"tls_version", tls.VersionName(state.Version),
					"alpn", state.NegotiatedProtocol,
				)
				if hub != nil {
					hub.addSession(codec)
					go probeNativeUDPSession(session, hub, cfg, log)
					go func() {
						<-m.CloseChan()
						hub.removeSession(codec.cid)
					}()
				} else {
					session.disableNativeUDP()
				}
			}(c)
		}
	}()
	for {
		c, e := portal.Accept()
		if e != nil {
			return e
		}
		go func(c net.Conn) {
			defer c.Close()
			session := sessions.nextSession()
			handleSOCKS(c, session, cfg, hub)
		}(c)
	}
}

func udpListenForTunnel(addr net.Addr) (string, error) {
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", fmt.Errorf("derive UDP listener: %w", err)
	}
	if host == "" {
		host = "0.0.0.0"
	}
	return net.JoinHostPort(host, port), nil
}
func runExit(cfg Config, sb *singBoxRuntime, log *slog.Logger) error {
	tc, e := tlsConfig(cfg, false)
	if e != nil {
		return e
	}
	delay := 500 * time.Millisecond
	for {
		raw, e := dialTunnelServer(cfg, sb)
		if e != nil {
			log.Warn("tunnel server dial failed", "server", cfg.Server, "error", e)
			time.Sleep(delay)
			delay = nextDelay(delay)
			continue
		}
		log.Debug("tunnel TCP connection established", "server", cfg.Server, "peer", raw.RemoteAddr().String())
		t := tls.Client(raw, tc)
		stage := "tls handshake"
		if e = t.Handshake(); e == nil {
			stage = "authentication handshake"
			e = appHandshake(t, tokenValue(cfg), false)
		}
		var negotiated string
		if e == nil {
			negotiated = t.ConnectionState().NegotiatedProtocol
			if negotiated != alpn {
				e = fmt.Errorf("ALPN mismatch: got %q, want %q", negotiated, alpn)
			}
		}
		if e == nil {
			stage = "native UDP session setup"
			codec, codecErr := newNativeDatagramCodec(t, false)
			if codecErr != nil {
				e = codecErr
			} else {
				stage = "yamux client setup"
				m, se := yamux.Client(t, yamux.DefaultConfig())
				if se == nil {
					log.Info(
						"tunnel session established",
						"server", cfg.Server,
						"native_cid", codec.cid,
						"tls_version", tls.VersionName(t.ConnectionState().Version),
						"alpn", negotiated,
					)
					delay = 500 * time.Millisecond
					for {
						st, se := m.AcceptStream()
						if se != nil {
							log.Warn("tunnel session stream accept stopped", "error", se)
							break
						}
						go func(st net.Conn) {
							defer st.Close()
							if e := handleExitStream(st, cfg, sb, codec, log); e != nil {
								log.Warn("exit stream ended", "error", e)
							}
						}(st)
					}
					m.Close()
				} else {
					e = se
				}
			}
		}
		if e != nil {
			log.Warn(
				"tunnel connection attempt failed",
				"server", cfg.Server,
				"stage", stage,
				"retry_in", delay.String(),
				"error", e,
			)
		}
		t.Close()
		time.Sleep(delay)
		delay = nextDelay(delay)
	}
}

func dialTunnelServer(cfg Config, sb *singBoxRuntime) (net.Conn, error) {
	if sb != nil {
		t, err := udpAddressTarget(cfg.Server)
		if err != nil {
			return nil, fmt.Errorf("invalid tunnel server address: %w", err)
		}
		return sb.dialTunnelTCP(context.Background(), t)
	}
	if cfg.ServerDialSOCKS5 == "" {
		return net.DialTimeout("tcp", cfg.Server, time.Duration(cfg.ConnectTimeout))
	}
	host, portText, err := net.SplitHostPort(cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("invalid tunnel server address: %w", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || host == "" {
		return nil, fmt.Errorf("invalid tunnel server address: %s", cfg.Server)
	}
	return socksDialTimeout(cfg.ServerDialSOCKS5, target{Host: host, Port: uint16(port)}, time.Duration(cfg.ConnectTimeout))
}

func nextDelay(d time.Duration) time.Duration {
	d *= 2
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}
func tokenValue(c Config) string { return env(c.TokenEnv) }
