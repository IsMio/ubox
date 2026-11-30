package tunnel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

type udpActivity struct {
	mu       sync.Mutex
	last     target
	lastSeen time.Time
	hasLast  bool
}

func (a *udpActivity) note(destination target, now time.Time) {
	a.mu.Lock()
	a.last = destination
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

	firstBuffer := make([]byte, maxUDPFrame)
	firstLength, peer, err := client.ReadFromUDP(firstBuffer)
	if err != nil {
		return err
	}
	firstDestination, offset, err := parseSocksDatagram(firstBuffer[:firstLength])
	if err != nil {
		return err
	}
	firstFrame, err := marshalUOTFrame(firstDestination, firstBuffer[offset:firstLength])
	if err != nil {
		return err
	}
	if err = writeFull(stream, firstFrame); err != nil {
		return err
	}
	var status [1]byte
	if _, err = io.ReadFull(stream, status[:]); err != nil {
		return err
	}
	if status[0] != 0 {
		return errors.New("exit UDP route failed")
	}
	processUDPStats.packetsEntry.Add(1)
	processUDPStats.bytesEntry.Add(uint64(len(firstFrame)))

	out := newUDPFrameQueue(cfg, stream, udpEntryToExit)
	defer out.Close()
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
	go func() {
		stop(<-out.Done())
	}()
	go func() {
		var one [1]byte
		_, readErr := control.Read(one[:])
		stop(readErr)
	}()

	var peerMu sync.Mutex
	currentPeer := peer
	activity := &udpActivity{}
	activity.note(firstDestination, time.Now())
	go func() {
		buffer := make([]byte, maxUDPFrame)
		for {
			length, source, readErr := client.ReadFromUDP(buffer)
			if readErr != nil {
				stop(readErr)
				return
			}
			extendDeadline()
			destination, payloadOffset, parseErr := parseSocksDatagram(buffer[:length])
			if parseErr != nil {
				processUDPStats.recordDrop("invalid_socks")
				continue
			}
			peerMu.Lock()
			currentPeer = &net.UDPAddr{
				IP:   append(net.IP(nil), source.IP...),
				Port: source.Port,
				Zone: source.Zone,
			}
			peerMu.Unlock()
			activity.note(destination, time.Now())
			frame, frameErr := marshalUOTFrame(destination, buffer[payloadOffset:length])
			if frameErr != nil {
				processUDPStats.recordDrop("invalid_frame")
				continue
			}
			if enqueueErr := out.enqueue(frame); enqueueErr != nil {
				stop(enqueueErr)
				return
			}
		}
	}()

	stopKeepAlive := make(chan struct{})
	defer close(stopKeepAlive)
	go func() {
		interval := time.Duration(cfg.UDPKeepAlive) / 2
		if interval < 100*time.Millisecond {
			interval = 100 * time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				destination, found := activity.due(
					time.Now(),
					time.Duration(cfg.UDPKeepAlive),
				)
				if !found {
					continue
				}
				frame, frameErr := marshalUOTFrame(destination, nil)
				if frameErr != nil || out.enqueue(frame) != nil {
					processUDPStats.recordDrop("keepalive_failed")
				}
			case <-stopKeepAlive:
				return
			}
		}
	}()

	go func() {
		readBuffer := make([]byte, maxUDPFrame)
		reply := make([]byte, 0, maxUDPFrame+3+1+255+2)
		for {
			source, payload, readErr := readUOTFrame(stream, readBuffer)
			if readErr != nil {
				stop(readErr)
				return
			}
			extendDeadline()
			if len(payload) == 0 {
				continue
			}
			peerMu.Lock()
			destination := currentPeer
			peerMu.Unlock()
			if destination == nil {
				continue
			}
			reply = reply[:0]
			reply = append(reply, 0, 0, 0)
			reply = appendSocksAddr(reply, source)
			reply = append(reply, payload...)
			if _, writeErr := client.WriteToUDP(reply, destination); writeErr != nil {
				processUDPStats.recordDrop("client_write")
			}
		}
	}()

	err = <-result
	_ = client.Close()
	_ = stream.Close()
	return err
}

func udpExit(
	stream net.Conn,
	cfg Config,
	singBox *singBoxRuntime,
	_ *slog.Logger,
) error {
	request, err := uot.ReadRequest(stream)
	if err != nil {
		return err
	}
	if request.IsConnect || request.Destination.Fqdn != uot.MagicAddress {
		return errors.New("exit requires UoT v2 non-connect mode")
	}

	firstBuffer := make([]byte, maxUDPFrame)
	firstDestination, firstPayload, err := readUOTFrame(stream, firstBuffer)
	if err != nil {
		return err
	}
	resolver := newUDPTargetResolver(
		cfg.DenyPrivate,
		time.Duration(cfg.UDPResolveCacheTTL),
	)
	resolvedFirst, err := resolver.resolve(firstDestination)
	if err != nil {
		_, _ = stream.Write([]byte{1})
		return err
	}
	firstMappedDestination, err := singBoxDestination(firstDestination)
	if err != nil {
		_, _ = stream.Write([]byte{1})
		return err
	}

	idleTimeout := time.Duration(cfg.IdleTimeout)
	if idleTimeout <= 0 {
		idleTimeout = 120 * time.Second
	}
	gate := newGateWriter(stream)
	defer gate.open()
	out := newUDPFrameQueue(cfg, gate, udpExitToEntry)
	defer out.Close()
	uotConn := uot.NewConn(stream, *request)
	result := newRouteResult()
	routed := &queuedUOTPacketConn{
		conn:             uotConn,
		queue:            out,
		result:           result,
		idleTimeout:      idleTimeout,
		resolver:         resolver,
		firstDestination: firstMappedDestination,
		firstPayload:     append([]byte(nil), firstPayload...),
		hasFirst:         true,
	}
	done := make(chan struct{})
	var doneOnce sync.Once
	onClose := func(error) {
		doneOnce.Do(func() { close(done) })
	}

	processUDPStats.activeAssociations.Add(1)
	defer processUDPStats.activeAssociations.Add(-1)
	if err = singBox.routeUDP(
		context.Background(),
		routed,
		firstDestination,
		targetAddress(resolvedFirst),
		onClose,
	); err != nil {
		_, _ = stream.Write([]byte{1})
		return err
	}
	if err = result.wait(time.Duration(cfg.ConnectTimeout)); err != nil {
		_, _ = stream.Write([]byte{1})
		return err
	}
	if _, err = stream.Write([]byte{0}); err != nil {
		return err
	}
	gate.open()
	go func() {
		<-out.Done()
		doneOnce.Do(func() { close(done) })
	}()
	<-done
	_ = stream.Close()
	return nil
}

type queuedUOTPacketConn struct {
	conn        *uot.Conn
	queue       *udpFrameQueue
	result      *routeResult
	idleTimeout time.Duration
	resolver    *udpTargetResolver

	firstMu          sync.Mutex
	firstDestination M.Socksaddr
	firstPayload     []byte
	hasFirst         bool
}

func (c *queuedUOTPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.firstMu.Lock()
	if c.hasFirst {
		destination, err := c.resolve(c.firstDestination)
		payload := c.firstPayload
		c.firstPayload = nil
		c.hasFirst = false
		c.firstMu.Unlock()
		if err != nil {
			return M.Socksaddr{}, err
		}
		_, err = buffer.Write(payload)
		return destination, err
	}
	c.firstMu.Unlock()
	_ = c.conn.SetReadDeadline(time.Now().Add(c.idleTimeout))
	destination, err := c.conn.ReadPacket(buffer)
	if err != nil {
		return M.Socksaddr{}, err
	}
	return c.resolve(destination)
}

func (c *queuedUOTPacketConn) ReadFrom(payload []byte) (int, net.Addr, error) {
	c.firstMu.Lock()
	if c.hasFirst {
		destination, resolveErr := c.resolve(c.firstDestination)
		firstPayload := c.firstPayload
		c.firstPayload = nil
		c.hasFirst = false
		c.firstMu.Unlock()
		if resolveErr != nil {
			return 0, nil, resolveErr
		}
		n := copy(payload, firstPayload)
		if n != len(firstPayload) {
			return n, nil, io.ErrShortBuffer
		}
		return n, destination.UDPAddr(), nil
	}
	c.firstMu.Unlock()
	_ = c.conn.SetReadDeadline(time.Now().Add(c.idleTimeout))
	n, address, err := c.conn.ReadFrom(payload)
	if err != nil {
		return 0, nil, err
	}
	destination, err := c.resolve(M.SocksaddrFromNet(address))
	if err != nil {
		return 0, nil, err
	}
	return n, destination.UDPAddr(), nil
}

func (c *queuedUOTPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	frame, err := marshalUOTFrame(targetFromSocksaddr(destination), buffer.Bytes())
	if err != nil {
		return err
	}
	return c.queue.enqueue(frame)
}

func (c *queuedUOTPacketConn) WriteTo(payload []byte, address net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(address)
	frame, err := marshalUOTFrame(targetFromSocksaddr(destination), payload)
	if err != nil {
		return 0, err
	}
	if err = c.queue.enqueue(frame); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (c *queuedUOTPacketConn) PacketConnHandshakeSuccess(net.PacketConn) error {
	c.result.success()
	return nil
}

func (c *queuedUOTPacketConn) resolve(destination M.Socksaddr) (M.Socksaddr, error) {
	resolved, err := c.resolver.resolve(targetFromSocksaddr(destination))
	if err != nil {
		return M.Socksaddr{}, err
	}
	return singBoxDestination(resolved)
}

func (c *queuedUOTPacketConn) HandshakeFailure(err error) error {
	c.result.failure(err)
	return nil
}

func (c *queuedUOTPacketConn) Close() error {
	return c.conn.Close()
}

func (c *queuedUOTPacketConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *queuedUOTPacketConn) SetDeadline(deadline time.Time) error {
	return c.conn.SetDeadline(deadline)
}

func (c *queuedUOTPacketConn) SetReadDeadline(deadline time.Time) error {
	return c.conn.SetReadDeadline(deadline)
}

func (c *queuedUOTPacketConn) SetWriteDeadline(deadline time.Time) error {
	return c.conn.SetWriteDeadline(deadline)
}

func targetFromSocksaddr(address M.Socksaddr) target {
	host := address.AddrString()
	if address.Addr.IsValid() {
		host = address.Addr.Unmap().String()
	}
	return target{Host: host, Port: address.Port}
}

type gateWriter struct {
	writer io.Writer
	gate   chan struct{}
	once   sync.Once
}

func newGateWriter(writer io.Writer) *gateWriter {
	return &gateWriter{
		writer: writer,
		gate:   make(chan struct{}),
	}
}

func (w *gateWriter) Write(payload []byte) (int, error) {
	<-w.gate
	return w.writer.Write(payload)
}

func (w *gateWriter) open() {
	w.once.Do(func() { close(w.gate) })
}

var _ N.PacketConn = (*queuedUOTPacketConn)(nil)
