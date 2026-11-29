package tunnel

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

type udpActivity struct {
	mu       sync.Mutex
	last     target
	lastSeen time.Time
	hasLast  bool
}

func (a *udpActivity) note(dst target, now time.Time) {
	a.mu.Lock()
	a.last = dst
	a.lastSeen = now
	a.hasLast = true
	a.mu.Unlock()
}

func (a *udpActivity) due(now time.Time, idle time.Duration) (target, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.hasLast || now.Sub(a.lastSeen) < idle {
		return target{}, false
	}
	a.lastSeen = now
	return a.last, true
}

type queuedExitDatagram struct {
	dst     target
	payload []byte
	queued  time.Time
}

type exitUDPSendQueue struct {
	send       func(target, []byte) error
	maxPackets int
	maxBytes   int
	maxAge     time.Duration

	mu     sync.Mutex
	cond   *sync.Cond
	items  []queuedExitDatagram
	bytes  int
	closed bool
	done   chan error
}

func newExitUDPSendQueue(cfg Config, send func(target, []byte) error) *exitUDPSendQueue {
	q := &exitUDPSendQueue{
		send:       send,
		maxPackets: cfg.UDPQueuePackets,
		maxBytes:   cfg.UDPQueueBytes,
		maxAge:     time.Duration(cfg.UDPMaxQueueAge),
		done:       make(chan error, 1),
	}
	if q.maxPackets <= 0 {
		q.maxPackets = 32
	}
	if q.maxBytes <= 0 {
		q.maxBytes = 64 * 1024
	}
	if q.maxAge <= 0 {
		q.maxAge = 50 * time.Millisecond
	}
	q.cond = sync.NewCond(&q.mu)
	go q.run()
	return q
}

func (q *exitUDPSendQueue) enqueue(dst target, payload []byte) error {
	item := queuedExitDatagram{
		dst:     dst,
		payload: append([]byte(nil), payload...),
		queued:  time.Now(),
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return io.ErrClosedPipe
	}
	q.expireLocked(item.queued)
	for len(q.items) >= q.maxPackets {
		q.dropOldestLocked("exit_queue_full")
	}
	for q.bytes+len(item.payload) > q.maxBytes && len(q.items) > 0 {
		q.dropOldestLocked("exit_queue_bytes")
	}
	if len(item.payload) > q.maxBytes {
		q.mu.Unlock()
		processUDPStats.recordDrop("exit_packet_too_large")
		return nil
	}
	q.items = append(q.items, item)
	q.bytes += len(item.payload)
	processUDPStats.queueDepth.Add(1)
	q.cond.Signal()
	q.mu.Unlock()
	return nil
}

func (q *exitUDPSendQueue) expireLocked(now time.Time) {
	for len(q.items) > 0 && now.Sub(q.items[0].queued) > q.maxAge {
		q.dropOldestLocked("exit_expired")
	}
}

func (q *exitUDPSendQueue) dropOldestLocked(reason string) {
	item := q.items[0]
	copy(q.items, q.items[1:])
	q.items = q.items[:len(q.items)-1]
	q.bytes -= len(item.payload)
	processUDPStats.queueDepth.Add(-1)
	processUDPStats.recordDrop(reason)
}

func (q *exitUDPSendQueue) run() {
	for {
		q.mu.Lock()
		for len(q.items) == 0 && !q.closed {
			q.cond.Wait()
		}
		if q.closed {
			q.releaseAllLocked()
			q.mu.Unlock()
			q.done <- nil
			return
		}
		q.expireLocked(time.Now())
		if len(q.items) == 0 {
			q.mu.Unlock()
			continue
		}
		item := q.items[0]
		copy(q.items, q.items[1:])
		q.items = q.items[:len(q.items)-1]
		q.bytes -= len(item.payload)
		processUDPStats.queueDepth.Add(-1)
		processUDPStats.queueDwell.observe(time.Since(item.queued).Seconds())
		q.mu.Unlock()

		started := time.Now()
		err := q.send(item.dst, item.payload)
		processUDPStats.writeBlock.observe(time.Since(started).Seconds())
		if err != nil {
			q.mu.Lock()
			q.closed = true
			q.releaseAllLocked()
			q.mu.Unlock()
			q.done <- err
			return
		}
	}
}

func (q *exitUDPSendQueue) releaseAllLocked() {
	if len(q.items) > 0 {
		processUDPStats.queueDepth.Add(-int64(len(q.items)))
	}
	q.items = nil
	q.bytes = 0
}

func (q *exitUDPSendQueue) Close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *exitUDPSendQueue) Done() <-chan error {
	return q.done
}

func runEntryUDPAssociation(
	control net.Conn,
	client *net.UDPConn,
	stream net.Conn,
	idleTimeout time.Duration,
	cfg Config,
) error {
	if idleTimeout <= 0 {
		idleTimeout = 120 * time.Second
	}
	processUDPStats.activeAssociations.Add(1)
	defer processUDPStats.activeAssociations.Add(-1)

	extendDeadline := func() {
		deadline := time.Now().Add(idleTimeout)
		_ = client.SetReadDeadline(deadline)
		_ = stream.SetReadDeadline(deadline)
	}
	extendDeadline()

	result := make(chan error, 4)
	stop := func(err error) {
		if err == nil {
			err = io.EOF
		}
		select {
		case result <- err:
		default:
		}
	}

	out := newUDPFrameQueue(cfg, stream, udpEntryToExit)
	defer out.Close()
	go func() { stop(<-out.Done()) }()

	go func() {
		var one [1]byte
		_, err := control.Read(one[:])
		stop(err)
	}()

	var peerMu sync.Mutex
	var peer *net.UDPAddr
	go func() {
		buf := make([]byte, maxUDPFrame)
		for {
			n, source, err := client.ReadFromUDP(buf)
			if err != nil {
				stop(err)
				return
			}
			extendDeadline()
			if _, _, err := parseSocksDatagram(buf[:n]); err != nil {
				processUDPStats.recordDrop("invalid_socks")
				continue
			}
			peerMu.Lock()
			peer = &net.UDPAddr{IP: append(net.IP(nil), source.IP...), Port: source.Port, Zone: source.Zone}
			peerMu.Unlock()
			if err := out.enqueue(buf[:n]); err != nil {
				stop(err)
				return
			}
		}
	}()

	go func() {
		buf := make([]byte, maxUDPFrame)
		reply := make([]byte, 0, maxUDPFrame)
		for {
			frame, err := readUDPFrameInto(stream, buf)
			if err != nil {
				stop(err)
				return
			}
			extendDeadline()
			source, offset, err := parseSocksDatagram(frame)
			if err != nil {
				processUDPStats.recordDrop("invalid_socks")
				continue
			}
			if offset == len(frame) {
				// An empty payload is the exit's NAT keepalive response.
				continue
			}
			peerMu.Lock()
			destination := peer
			peerMu.Unlock()
			if destination == nil {
				continue
			}
			reply = reply[:0]
			reply = append(reply, 0, 0, 0)
			reply = appendSocksAddr(reply, source)
			reply = append(reply, frame[offset:]...)
			if _, err := client.WriteToUDP(reply, destination); err != nil {
				processUDPStats.recordDrop("client_write")
			}
		}
	}()

	err := <-result
	_ = client.Close()
	_ = stream.Close()
	return err
}

func udpExit(stream net.Conn, cfg Config, sb *singBoxRuntime) error {
	transport, err := newExitUDPTransport(cfg, sb)
	if err != nil {
		return err
	}
	defer transport.Close()
	processUDPStats.activeAssociations.Add(1)
	defer processUDPStats.activeAssociations.Add(-1)

	idleTimeout := time.Duration(cfg.IdleTimeout)
	if idleTimeout <= 0 {
		idleTimeout = 120 * time.Second
	}
	extendDeadline := func() {
		deadline := time.Now().Add(idleTimeout)
		_ = stream.SetReadDeadline(deadline)
		_ = transport.SetReadDeadline(deadline)
	}
	extendDeadline()

	result := make(chan error, 4)
	stop := func(err error) {
		if err == nil {
			err = io.EOF
		}
		select {
		case result <- err:
		default:
		}
	}

	out := newUDPFrameQueue(cfg, stream, udpExitToEntry)
	defer out.Close()
	go func() { stop(<-out.Done()) }()

	activity := &udpActivity{}
	toTarget := newExitUDPSendQueue(cfg, func(dst target, payload []byte) error {
		activity.note(dst, time.Now())
		return transport.Send(dst, payload)
	})
	defer toTarget.Close()
	go func() { stop(<-toTarget.Done()) }()

	stopKeepAlive := make(chan struct{})
	defer close(stopKeepAlive)
	keepAlive := time.Duration(cfg.UDPKeepAlive)
	if keepAlive <= 0 {
		keepAlive = 20 * time.Second
	}
	go func() {
		interval := keepAlive / 2
		if interval < 100*time.Millisecond {
			interval = 100 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				dst, ok := activity.due(time.Now(), keepAlive)
				if !ok {
					continue
				}
				if err := transport.Send(dst, nil); err != nil {
					processUDPStats.recordDrop("keepalive_failed")
				}
			case <-stopKeepAlive:
				return
			}
		}
	}()

	go func() {
		buf := make([]byte, maxUDPFrame)
		for {
			frame, err := readUDPFrameInto(stream, buf)
			if err != nil {
				stop(err)
				return
			}
			extendDeadline()
			dst, offset, err := parseSocksDatagram(frame)
			if err != nil {
				processUDPStats.recordDrop("invalid_socks")
				continue
			}
			if err := toTarget.enqueue(dst, frame[offset:]); err != nil {
				stop(err)
				return
			}
		}
	}()

	go func() {
		readBuf := make([]byte, maxUDPFrame)
		frameBuf := make([]byte, 0, maxUDPFrame)
		for {
			source, n, err := transport.Receive(readBuf)
			if err != nil {
				stop(err)
				return
			}
			extendDeadline()
			frameBuf = frameBuf[:0]
			frameBuf = append(frameBuf, 0, 0, 0)
			frameBuf = appendSocksAddr(frameBuf, source)
			frameBuf = append(frameBuf, readBuf[:n]...)
			if err := out.enqueue(frameBuf); err != nil {
				stop(err)
				return
			}
		}
	}()

	err = <-result
	_ = stream.Close()
	_ = transport.Close()
	return err
}

type exitUDPTransport interface {
	Send(dst target, payload []byte) error
	Receive(buf []byte) (target, int, error)
	SetReadDeadline(deadline time.Time) error
	Close() error
}

type directUDPTransport struct {
	conn     *net.UDPConn
	resolver *udpTargetResolver
}

func newExitUDPTransport(cfg Config, sb *singBoxRuntime) (exitUDPTransport, error) {
	ttl := time.Duration(cfg.UDPResolveCacheTTL)
	if sb != nil {
		return newSingBoxUDPTransport(
			sb,
			sb.outbound,
			cfg.DenyPrivate,
			ttl,
			nil,
		)
	}
	if cfg.DialSOCKS5 != "" {
		return newSocksUDPTransport(
			cfg.DialSOCKS5,
			time.Duration(cfg.ConnectTimeout),
			cfg.DenyPrivate,
			ttl,
		)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, err
	}
	return &directUDPTransport{
		conn:     conn,
		resolver: newUDPTargetResolver(cfg.DenyPrivate, ttl),
	}, nil
}

func newNativeCarrierTransport(cfg Config, sb *singBoxRuntime) (exitUDPTransport, error) {
	ttl := time.Duration(cfg.UDPResolveCacheTTL)
	if sb != nil {
		server, err := udpAddressTarget(cfg.Server)
		if err != nil {
			return nil, err
		}
		return newSingBoxUDPTransport(
			sb,
			sb.tunnelOutbound,
			false,
			ttl,
			&server,
		)
	}
	if cfg.ServerDialSOCKS5 != "" {
		// The tunnel server is operator configuration rather than a SOCKS
		// destination, so deny_private only applies to exit traffic.
		return newSocksUDPTransport(
			cfg.ServerDialSOCKS5,
			time.Duration(cfg.ConnectTimeout),
			false,
			ttl,
		)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return nil, err
	}
	return &directUDPTransport{
		conn:     conn,
		resolver: newUDPTargetResolver(false, ttl),
	}, nil
}

func (t *directUDPTransport) Send(dst target, payload []byte) error {
	resolved, err := t.resolver.resolve(dst)
	if err != nil {
		return err
	}
	addr := &net.UDPAddr{IP: net.ParseIP(resolved.Host), Port: int(resolved.Port)}
	_, err = t.conn.WriteToUDP(payload, addr)
	return err
}

func (t *directUDPTransport) Receive(buf []byte) (target, int, error) {
	n, source, err := t.conn.ReadFromUDP(buf)
	if err != nil {
		return target{}, 0, err
	}
	ip := source.IP
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return target{Host: ip.String(), Port: uint16(source.Port)}, n, nil
}

func (t *directUDPTransport) SetReadDeadline(deadline time.Time) error {
	return t.conn.SetReadDeadline(deadline)
}

func (t *directUDPTransport) Close() error {
	return t.conn.Close()
}

type socksUDPTransport struct {
	control  net.Conn
	relay    *net.UDPConn
	resolver *udpTargetResolver
}

func newSocksUDPTransport(
	proxy string,
	timeout time.Duration,
	denyPrivate bool,
	resolveCacheTTL time.Duration,
) (*socksUDPTransport, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	control, err := net.DialTimeout("tcp", proxy, timeout)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*socksUDPTransport, error) {
		_ = control.Close()
		return nil, err
	}
	_ = control.SetDeadline(time.Now().Add(timeout))
	if _, err = control.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var method [2]byte
	if _, err = io.ReadFull(control, method[:]); err != nil {
		return fail(err)
	}
	if method != [2]byte{5, 0} {
		return fail(errors.New("SOCKS5 UDP proxy requires unsupported auth"))
	}
	if _, err = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return fail(err)
	}
	var header [4]byte
	if _, err = io.ReadFull(control, header[:]); err != nil {
		return fail(err)
	}
	if header[0] != 5 || header[1] != 0 || header[2] != 0 {
		return fail(fmt.Errorf("SOCKS5 UDP ASSOCIATE failed: %d", header[1]))
	}
	relayAddress, err := readTargetATYP(control, header[3])
	if err != nil {
		return fail(err)
	}
	if relayAddress.Host == "0.0.0.0" || relayAddress.Host == "::" {
		remote, ok := control.RemoteAddr().(*net.TCPAddr)
		if !ok {
			return fail(errors.New("invalid SOCKS5 relay address"))
		}
		relayAddress.Host = remote.IP.String()
	}
	udpAddress, err := net.ResolveUDPAddr(
		"udp4",
		net.JoinHostPort(relayAddress.Host, fmt.Sprint(relayAddress.Port)),
	)
	if err != nil {
		return fail(err)
	}
	relay, err := net.DialUDP("udp4", nil, udpAddress)
	if err != nil {
		return fail(err)
	}
	_ = control.SetDeadline(time.Time{})
	return &socksUDPTransport{
		control:  control,
		relay:    relay,
		resolver: newUDPTargetResolver(denyPrivate, resolveCacheTTL),
	}, nil
}

func (t *socksUDPTransport) Send(dst target, payload []byte) error {
	resolved, err := t.resolver.resolve(dst)
	if err != nil {
		return err
	}
	frame := append([]byte{0, 0, 0}, appendSocksAddr(nil, resolved)...)
	frame = append(frame, payload...)
	_, err = t.relay.Write(frame)
	return err
}

func (t *socksUDPTransport) Receive(buf []byte) (target, int, error) {
	n, err := t.relay.Read(buf)
	if err != nil {
		return target{}, 0, err
	}
	source, offset, err := parseSocksDatagram(buf[:n])
	if err != nil {
		return target{}, 0, err
	}
	copy(buf, buf[offset:n])
	return source, n - offset, nil
}

func (t *socksUDPTransport) SetReadDeadline(deadline time.Time) error {
	return t.relay.SetReadDeadline(deadline)
}

func (t *socksUDPTransport) Close() error {
	_ = t.relay.Close()
	return t.control.Close()
}
