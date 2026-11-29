package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type singBoxRuntime struct {
	instance       *box.Box
	outbound       adapter.Outbound
	tunnelOutbound adapter.Outbound
	cancel         context.CancelFunc
	timeout        time.Duration

	closeOnce sync.Once
	closeErr  error
}

func startSingBox(cfg Config, log *slog.Logger) (*singBoxRuntime, error) {
	if cfg.SingBox == nil {
		return nil, nil
	}
	ctx, cancel, options, err := prepareSingBoxOptions(cfg)
	if err != nil {
		return nil, err
	}

	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create sing-box instance: %w", err)
	}
	if err = instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		return nil, fmt.Errorf("start sing-box instance: %w", err)
	}
	defaultOutbound := instance.Outbound().Default()
	if defaultOutbound == nil {
		_ = instance.Close()
		cancel()
		return nil, errors.New("sing-box has no default outbound")
	}
	tunnelOutbound := defaultOutbound
	if tag := cfg.SingBox.TunnelOutbound; tag != "" {
		var found bool
		tunnelOutbound, found = instance.Outbound().Outbound(tag)
		if !found || tunnelOutbound == nil {
			_ = instance.Close()
			cancel()
			return nil, fmt.Errorf(
				"sing_box.tunnel_outbound %q was not found",
				tag,
			)
		}
	}

	timeout := time.Duration(cfg.ConnectTimeout)
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	log.Info(
		"sing-box exit runtime started",
		"config_file", cfg.SingBox.ConfigFile,
		"application_outbound", defaultOutbound.Tag(),
		"tunnel_outbound", tunnelOutbound.Tag(),
	)
	return &singBoxRuntime{
		instance:       instance,
		outbound:       defaultOutbound,
		tunnelOutbound: tunnelOutbound,
		cancel:         cancel,
		timeout:        timeout,
	}, nil
}

func ValidateSingBoxConfig(cfg Config) error {
	if cfg.SingBox == nil {
		return nil
	}
	_, cancel, _, err := prepareSingBoxOptions(cfg)
	cancel()
	return err
}

func prepareSingBoxOptions(
	cfg Config,
) (context.Context, context.CancelFunc, option.Options, error) {
	content, err := os.ReadFile(cfg.SingBox.ConfigFile)
	if err != nil {
		return nil, nil, option.Options{}, fmt.Errorf(
			"read sing_box.config_file %q: %w",
			cfg.SingBox.ConfigFile,
			err,
		)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ctx = include.Context(ctx)
	options, err := singjson.UnmarshalExtendedContext[option.Options](ctx, content)
	if err != nil {
		cancel()
		return nil, nil, option.Options{}, fmt.Errorf(
			"parse sing_box.config_file %q: %w",
			cfg.SingBox.ConfigFile,
			err,
		)
	}
	if len(options.Inbounds) != 0 {
		cancel()
		return nil, nil, option.Options{}, errors.New(
			"sing_box.config_file must not define inbounds",
		)
	}
	return ctx, cancel, options, nil
}

func (s *singBoxRuntime) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.instance.Close()
		s.cancel()
	})
	return s.closeErr
}

func (s *singBoxRuntime) dialTCP(ctx context.Context, destination target) (net.Conn, error) {
	return s.dialOutboundTCP(ctx, s.outbound, destination)
}

func (s *singBoxRuntime) dialTunnelTCP(
	ctx context.Context,
	destination target,
) (net.Conn, error) {
	return s.dialOutboundTCP(ctx, s.tunnelOutbound, destination)
}

func (s *singBoxRuntime) dialOutboundTCP(
	ctx context.Context,
	outbound adapter.Outbound,
	destination target,
) (net.Conn, error) {
	address, err := singBoxDestination(destination)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return outbound.DialContext(ctx, N.NetworkTCP, address)
}

func singBoxDestination(destination target) (M.Socksaddr, error) {
	address := M.ParseSocksaddrHostPort(destination.Host, destination.Port)
	if !address.IsValid() {
		return M.Socksaddr{}, fmt.Errorf(
			"invalid sing-box destination %s:%d",
			destination.Host,
			destination.Port,
		)
	}
	return address, nil
}

type singBoxUDPTransport struct {
	runtime  *singBoxRuntime
	outbound adapter.Outbound
	resolver *udpTargetResolver

	initMu sync.Mutex
	mu     sync.Mutex
	conn   net.PacketConn

	deadline time.Time
	closed   bool
	ready    chan struct{}
	readyOne sync.Once
	closeOne sync.Once
	closeCh  chan struct{}
}

func newSingBoxUDPTransport(
	runtime *singBoxRuntime,
	outbound adapter.Outbound,
	denyPrivate bool,
	resolveCacheTTL time.Duration,
	initial *target,
) (exitUDPTransport, error) {
	transport := &singBoxUDPTransport{
		runtime:  runtime,
		outbound: outbound,
		resolver: newUDPTargetResolver(denyPrivate, resolveCacheTTL),
		ready:    make(chan struct{}),
		closeCh:  make(chan struct{}),
	}
	if initial != nil {
		if err := transport.ensure(*initial); err != nil {
			_ = transport.Close()
			return nil, err
		}
	}
	return transport, nil
}

func (t *singBoxUDPTransport) Send(destination target, payload []byte) error {
	if err := t.ensure(destination); err != nil {
		return err
	}
	t.mu.Lock()
	conn := t.conn
	t.mu.Unlock()
	if conn == nil {
		return net.ErrClosed
	}
	resolved, err := t.resolver.resolve(destination)
	if err != nil {
		return err
	}
	address, err := singBoxDestination(resolved)
	if err != nil {
		return err
	}
	_, err = conn.WriteTo(payload, address.UDPAddr())
	return err
}

func (t *singBoxUDPTransport) ensure(destination target) error {
	resolved, err := t.resolver.resolve(destination)
	if err != nil {
		return err
	}
	address, err := singBoxDestination(resolved)
	if err != nil {
		return err
	}

	t.initMu.Lock()
	defer t.initMu.Unlock()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return net.ErrClosed
	}
	if t.conn != nil {
		t.mu.Unlock()
		return nil
	}
	t.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), t.runtime.timeout)
	conn, err := t.outbound.ListenPacket(ctx, address)
	cancel()
	if err != nil {
		return err
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = conn.Close()
		return net.ErrClosed
	}
	t.conn = conn
	deadline := t.deadline
	t.mu.Unlock()
	if !deadline.IsZero() {
		if err = conn.SetReadDeadline(deadline); err != nil {
			_ = t.Close()
			return err
		}
	}
	t.readyOne.Do(func() { close(t.ready) })
	return nil
}

func (t *singBoxUDPTransport) Receive(buf []byte) (target, int, error) {
	select {
	case <-t.ready:
	case <-t.closeCh:
		return target{}, 0, net.ErrClosed
	}
	t.mu.Lock()
	conn := t.conn
	t.mu.Unlock()
	if conn == nil {
		return target{}, 0, net.ErrClosed
	}
	n, source, err := conn.ReadFrom(buf)
	if err != nil {
		return target{}, 0, err
	}
	destination, err := targetFromNetAddr(source)
	if err != nil {
		return target{}, 0, err
	}
	return destination, n, nil
}

func targetFromNetAddr(address net.Addr) (target, error) {
	source := M.SocksaddrFromNet(address)
	if !source.IsValid() {
		return target{}, fmt.Errorf("invalid UDP source address %q", address)
	}
	host := source.AddrString()
	if source.Addr.IsValid() {
		host = source.Addr.Unmap().String()
	}
	return target{Host: host, Port: source.Port}, nil
}

func (t *singBoxUDPTransport) SetReadDeadline(deadline time.Time) error {
	t.mu.Lock()
	t.deadline = deadline
	conn := t.conn
	t.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.SetReadDeadline(deadline)
}

func (t *singBoxUDPTransport) Close() error {
	var err error
	t.closeOne.Do(func() {
		t.mu.Lock()
		t.closed = true
		conn := t.conn
		t.conn = nil
		t.mu.Unlock()
		close(t.closeCh)
		if conn != nil {
			err = conn.Close()
		}
	})
	return err
}
