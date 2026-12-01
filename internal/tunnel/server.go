package tunnel

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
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
	defer sb.Close()
	return runExit(cfg, sb, log)
}

func runEntry(cfg Config, log *slog.Logger) error {
	tlsConfig, err := tlsConfig(cfg, true)
	if err != nil {
		return err
	}
	tunnelListener, err := net.Listen("tcp", cfg.TunnelListen)
	if err != nil {
		return err
	}
	defer tunnelListener.Close()
	socksListener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer socksListener.Close()

	var hub *nativeHub
	if cfg.UDPTransport == "auto" {
		udpBind, err := udpListenForTunnel(tunnelListener.Addr())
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
	log.Info(
		"tunnel entry listening",
		"tunnel", tunnelListener.Addr().String(),
		"socks", socksListener.Addr().String(),
	)
	sessions := newSessionPool(cfg.MaxSessions)
	go func() {
		for {
			raw, err := tunnelListener.Accept()
			if err != nil {
				log.Warn("tunnel accept stopped", "error", err)
				return
			}
			go acceptEntrySession(raw, tlsConfig, cfg, sessions, hub, log)
		}
	}()

	for {
		client, err := socksListener.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer client.Close()
			session := sessions.nextSession()
			handleSOCKS(client, session, cfg, hub)
		}()
	}
}

func acceptEntrySession(
	raw net.Conn,
	config *tls.Config,
	cfg Config,
	sessions *sessionPool,
	hub *nativeHub,
	log *slog.Logger,
) {
	peer := raw.RemoteAddr().String()
	tlsConn := tls.Server(raw, config)
	if err := tlsConn.Handshake(); err != nil {
		log.Warn("tunnel TLS handshake failed", "peer", peer, "error", err)
		_ = raw.Close()
		return
	}
	state := tlsConn.ConnectionState()
	if state.NegotiatedProtocol != alpn {
		log.Warn(
			"tunnel ALPN negotiation failed",
			"peer", peer,
			"actual", state.NegotiatedProtocol,
			"expected", alpn,
		)
		_ = tlsConn.Close()
		return
	}
	if err := appHandshake(tlsConn, tokenValue(cfg), true); err != nil {
		log.Warn("tunnel authentication handshake failed", "peer", peer, "error", err)
		_ = tlsConn.Close()
		return
	}
	codec, err := newNativeDatagramCodec(tlsConn, true)
	if err != nil {
		log.Warn("native UDP session setup failed", "peer", peer, "error", err)
		_ = tlsConn.Close()
		return
	}
	mux, err := yamux.Server(tlsConn, yamux.DefaultConfig())
	if err != nil {
		log.Warn("yamux server setup failed", "peer", peer, "error", err)
		_ = tlsConn.Close()
		return
	}
	session := sessions.add(mux, codec)
	if session == nil {
		log.Warn("tunnel session limit reached", "peer", peer, "max_sessions", cfg.MaxSessions)
		_ = mux.Close()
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
			<-mux.CloseChan()
			hub.removeSession(codec.cid)
		}()
	} else {
		session.disableNativeUDP()
	}
}

func udpListenForTunnel(address net.Addr) (string, error) {
	host, port, err := net.SplitHostPort(address.String())
	if err != nil {
		return "", fmt.Errorf("derive UDP listener: %w", err)
	}
	if host == "" {
		host = "0.0.0.0"
	}
	return net.JoinHostPort(host, port), nil
}

func runExit(cfg Config, singBox *singBoxRuntime, log *slog.Logger) error {
	tlsConfig, err := tlsConfig(cfg, false)
	if err != nil {
		return err
	}
	delay := 500 * time.Millisecond
	for {
		raw, err := dialTunnelServer(cfg, singBox)
		if err != nil {
			log.Warn("tunnel server dial failed", "server", cfg.Server, "error", err)
			time.Sleep(delay)
			delay = nextDelay(delay)
			continue
		}
		log.Debug(
			"tunnel TCP connection established",
			"server", cfg.Server,
			"peer", raw.RemoteAddr().String(),
		)
		tlsConn := tls.Client(raw, tlsConfig)
		stage := "tls handshake"
		if err = tlsConn.Handshake(); err == nil {
			stage = "authentication handshake"
			err = appHandshake(tlsConn, tokenValue(cfg), false)
		}
		if err == nil && tlsConn.ConnectionState().NegotiatedProtocol != alpn {
			err = fmt.Errorf(
				"ALPN mismatch: got %q, want %q",
				tlsConn.ConnectionState().NegotiatedProtocol,
				alpn,
			)
		}
		if err == nil {
			stage = "native UDP session setup"
			codec, codecErr := newNativeDatagramCodec(tlsConn, false)
			if codecErr != nil {
				err = codecErr
			} else {
				stage = "yamux client setup"
				mux, muxErr := yamux.Client(tlsConn, yamux.DefaultConfig())
				if muxErr != nil {
					err = muxErr
				} else {
					log.Info(
						"tunnel session established",
						"server", cfg.Server,
						"native_cid", codec.cid,
						"tls_version", tls.VersionName(tlsConn.ConnectionState().Version),
						"alpn", tlsConn.ConnectionState().NegotiatedProtocol,
					)
					delay = 500 * time.Millisecond
					serveExitSession(mux, cfg, singBox, codec, log)
					_ = mux.Close()
					err = fmt.Errorf("tunnel session closed")
				}
			}
		}
		if err != nil {
			log.Warn(
				"tunnel connection attempt failed",
				"server", cfg.Server,
				"stage", stage,
				"retry_in", delay.String(),
				"error", err,
			)
		}
		_ = tlsConn.Close()
		time.Sleep(delay)
		delay = nextDelay(delay)
	}
}

func serveExitSession(
	mux *yamux.Session,
	cfg Config,
	singBox *singBoxRuntime,
	codec *nativeDatagramCodec,
	log *slog.Logger,
) {
	semaphore := make(chan struct{}, cfg.MaxStreams)
	for {
		stream, err := mux.AcceptStream()
		if err != nil {
			return
		}
		select {
		case semaphore <- struct{}{}:
			go func() {
				defer func() {
					<-semaphore
					_ = stream.Close()
				}()
				if err := handleExitStream(stream, cfg, singBox, codec, log); err != nil {
					log.Debug("exit stream ended", "error", err)
				}
			}()
		default:
			_ = stream.Close()
		}
	}
}

func dialTunnelServer(cfg Config, singBox *singBoxRuntime) (net.Conn, error) {
	destination, err := parseTargetHostPort(cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("invalid tunnel server address: %w", err)
	}
	return singBox.dialTunnelTCP(context.Background(), destination)
}

func nextDelay(duration time.Duration) time.Duration {
	duration *= 2
	if duration > 30*time.Second {
		return 30 * time.Second
	}
	return duration
}

func tokenValue(cfg Config) string {
	return env(cfg.TokenEnv)
}
