package tunnel

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type singBoxRuntime struct {
	instance            *box.Box
	router              adapter.Router
	applicationOutbound adapter.Outbound
	tunnelOutbound      adapter.Outbound
	cancel              context.CancelFunc
	timeout             time.Duration

	closeOnce sync.Once
	closeErr  error
}

func startSingBox(cfg Config, log *slog.Logger) (*singBoxRuntime, error) {
	ctx, cancel := context.WithCancel(context.Background())
	ctx = include.Context(ctx)
	outbounds, err := singjson.UnmarshalExtendedContext[[]option.Outbound](
		ctx,
		cfg.Outbounds,
	)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("parse outbounds: %w", err)
	}
	options := option.Options{
		Outbounds: outbounds,
		Route: &option.RouteOptions{
			Final: cfg.ApplicationOutbound,
		},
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
	fail := func(err error) (*singBoxRuntime, error) {
		_ = instance.Close()
		cancel()
		return nil, err
	}

	applicationOutbound, found := instance.Outbound().Outbound(cfg.ApplicationOutbound)
	if !found || applicationOutbound == nil {
		return fail(fmt.Errorf("application_outbound %q was not found", cfg.ApplicationOutbound))
	}
	tunnelOutbound, found := instance.Outbound().Outbound(cfg.TunnelOutbound)
	if !found || tunnelOutbound == nil {
		return fail(fmt.Errorf("tunnel_outbound %q was not found", cfg.TunnelOutbound))
	}
	if !common.Contains(applicationOutbound.Network(), N.NetworkUDP) {
		return fail(fmt.Errorf(
			"application_outbound %q does not support UDP",
			cfg.ApplicationOutbound,
		))
	}
	if !common.Contains(tunnelOutbound.Network(), N.NetworkTCP) {
		return fail(fmt.Errorf(
			"tunnel_outbound %q does not support TCP",
			cfg.TunnelOutbound,
		))
	}

	timeout := time.Duration(cfg.ConnectTimeout)
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	log.Info(
		"sing-box exit runtime started",
		"application_outbound", cfg.ApplicationOutbound,
		"tunnel_outbound", cfg.TunnelOutbound,
		"route", "program-owned",
	)
	return &singBoxRuntime{
		instance:            instance,
		router:              instance.Router(),
		applicationOutbound: applicationOutbound,
		tunnelOutbound:      tunnelOutbound,
		cancel:              cancel,
		timeout:             timeout,
	}, nil
}

func ValidateSingBoxConfig(cfg Config) error {
	if cfg.Role != "exit" {
		return nil
	}
	runtime, err := startSingBox(
		cfg,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	if err != nil {
		return err
	}
	return runtime.Close()
}

func (s *singBoxRuntime) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.instance.Close()
		s.cancel()
	})
	return s.closeErr
}

func (s *singBoxRuntime) dialTunnelTCP(
	ctx context.Context,
	destination target,
) (net.Conn, error) {
	address, err := singBoxDestination(destination)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.tunnelOutbound.DialContext(ctx, N.NetworkTCP, address)
}

func (s *singBoxRuntime) routeTCP(
	ctx context.Context,
	conn net.Conn,
	destination target,
	destinationAddresses []netip.Addr,
	onClose N.CloseHandlerFunc,
) error {
	address, err := singBoxDestination(destination)
	if err != nil {
		return err
	}
	s.router.RouteConnectionEx(ctx, conn, adapter.InboundContext{
		Inbound:              "ubox",
		InboundType:          "ubox",
		Network:              N.NetworkTCP,
		Destination:          address,
		DestinationAddresses: destinationAddresses,
	}, onClose)
	return nil
}

func (s *singBoxRuntime) routeUDP(
	ctx context.Context,
	conn N.PacketConn,
	destination target,
	destinationAddresses []netip.Addr,
	onClose N.CloseHandlerFunc,
) error {
	address, err := singBoxDestination(destination)
	if err != nil {
		return err
	}
	s.router.RoutePacketConnectionEx(ctx, conn, adapter.InboundContext{
		Inbound:              "ubox",
		InboundType:          "ubox",
		Network:              N.NetworkUDP,
		Destination:          address,
		DestinationAddresses: destinationAddresses,
	}, onClose)
	return nil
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

func targetAddress(destination target) []netip.Addr {
	address, err := netip.ParseAddr(destination.Host)
	if err != nil {
		return nil
	}
	return []netip.Addr{address.Unmap()}
}
