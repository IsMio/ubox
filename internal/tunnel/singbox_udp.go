package tunnel

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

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
