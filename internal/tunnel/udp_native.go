package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	nativeControlTarget byte = 1
	nativeControlAck    byte = 2
)

type nativeReceivedDatagram struct {
	payload   []byte
	targetGen uint32
}

type nativeEntryAssociation struct {
	id        uint32
	codec     *nativeDatagramCodec
	cfg       Config
	in        chan nativeReceivedDatagram
	ready     chan struct{}
	readyOnce sync.Once

	peerMu sync.Mutex
	peer   *net.UDPAddr

	reassembler *nativeReassembler
}

func (a *nativeEntryAssociation) notePeer(addr *net.UDPAddr) {
	a.peerMu.Lock()
	a.peer = &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
	a.peerMu.Unlock()
}

func (a *nativeEntryAssociation) destination() *net.UDPAddr {
	a.peerMu.Lock()
	defer a.peerMu.Unlock()
	if a.peer == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), a.peer.IP...), Port: a.peer.Port, Zone: a.peer.Zone}
}

func (a *nativeEntryAssociation) acceptPacket(p nativePacket, now time.Time) {
	if nativeDatagramStale(p, now, time.Duration(a.cfg.UDPDatagramMaxAge)) {
		processUDPStats.recordDrop("native_stale")
		return
	}
	if p.frameType != nativeData {
		return
	}
	payload, err := a.reassembler.add(p, now)
	if err != nil {
		processUDPStats.recordDrop("native_reassembly")
		return
	}
	if payload == nil {
		return
	}
	processUDPStats.nativePacketsExit.Add(1)
	processUDPStats.nativeBytesExit.Add(uint64(len(payload)))
	select {
	case a.in <- nativeReceivedDatagram{payload: payload, targetGen: p.targetGen}:
	default:
		processUDPStats.recordDrop("native_inbound_full")
	}
}

type nativeHub struct {
	conn *net.UDPConn
	cfg  Config

	mu       sync.RWMutex
	sessions map[uint64]*nativeDatagramCodec
	assocs   map[nativeAssociationKey]*nativeEntryAssociation
}

type nativeAssociationKey struct {
	cid   uint64
	assoc uint32
}

func startNativeHub(bind string, cfg Config) (*nativeHub, error) {
	addr, err := net.ResolveUDPAddr("udp4", bind)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, err
	}
	h := &nativeHub{
		conn:     conn,
		cfg:      cfg,
		sessions: make(map[uint64]*nativeDatagramCodec),
		assocs:   make(map[nativeAssociationKey]*nativeEntryAssociation),
	}
	go h.loop()
	return h, nil
}

func (h *nativeHub) Close() error {
	return h.conn.Close()
}

func (h *nativeHub) addSession(codec *nativeDatagramCodec) {
	h.mu.Lock()
	h.sessions[codec.cid] = codec
	h.mu.Unlock()
}

func (h *nativeHub) removeSession(cid uint64) {
	h.mu.Lock()
	delete(h.sessions, cid)
	for key := range h.assocs {
		if key.cid == cid {
			delete(h.assocs, key)
		}
	}
	h.mu.Unlock()
}

func (h *nativeHub) register(a *nativeEntryAssociation) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions[a.codec.cid] == nil {
		return false
	}
	key := nativeAssociationKey{cid: a.codec.cid, assoc: a.id}
	if h.assocs[key] != nil {
		return false
	}
	h.assocs[key] = a
	return true
}

func (h *nativeHub) unregister(a *nativeEntryAssociation) {
	h.mu.Lock()
	delete(h.assocs, nativeAssociationKey{cid: a.codec.cid, assoc: a.id})
	h.mu.Unlock()
}

func (h *nativeHub) lookup(cid uint64, assoc uint32) (*nativeDatagramCodec, *nativeEntryAssociation) {
	h.mu.RLock()
	codec := h.sessions[cid]
	a := h.assocs[nativeAssociationKey{cid: cid, assoc: assoc}]
	h.mu.RUnlock()
	return codec, a
}

func (h *nativeHub) loop() {
	buf := make([]byte, 65535)
	for {
		n, source, err := h.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		cid, err := peekNativeCID(buf[:n])
		if err != nil {
			processUDPStats.recordDrop("native_invalid_header")
			continue
		}
		codec, _ := h.lookup(cid, 0)
		if codec == nil {
			processUDPStats.recordDrop("native_unknown_session")
			continue
		}
		packet, err := codec.open(buf[:n])
		if err != nil {
			processUDPStats.recordDrop("native_auth")
			continue
		}
		if nativeDatagramStale(packet, time.Now(), time.Duration(h.cfg.UDPDatagramMaxAge)) {
			processUDPStats.recordDrop("native_stale")
			continue
		}
		_, assoc := h.lookup(cid, packet.assoc)
		if assoc == nil {
			processUDPStats.recordDrop("native_unknown_association")
			continue
		}
		assoc.notePeer(source)
		switch packet.frameType {
		case nativeHello, nativeProbe:
			if err := sendNativeControl(h.conn, assoc.codec, assoc.id, nativeAck, source, uint16(len(packet.payload))); err != nil {
				processUDPStats.recordDrop("native_ack_failed")
			}
		case nativeAck:
			assoc.readyOnce.Do(func() { close(assoc.ready) })
		case nativeData:
			assoc.acceptPacket(packet, time.Now())
		}
	}
}

func sendNativeControl(conn *net.UDPConn, codec *nativeDatagramCodec, assoc uint32, frameType nativeFrameType, dst *net.UDPAddr, payloadLen uint16) error {
	p, err := sealNativeControl(codec, assoc, frameType, payloadLen)
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDP(p, dst)
	return err
}

func sealNativeControl(codec *nativeDatagramCodec, assoc uint32, frameType nativeFrameType, payloadLen uint16) ([]byte, error) {
	payload := make([]byte, 0)
	return codec.seal(nativePacket{
		assoc:       assoc,
		frameType:   frameType,
		messageID:   codec.newMessageID(),
		fragCount:   1,
		originalLen: payloadLen,
		payload:     payload,
	})
}

func sendNativeDatagram(conn *net.UDPConn, codec *nativeDatagramCodec, assoc uint32, frameType nativeFrameType, targetGen uint32, mtu int, payload []byte, dst *net.UDPAddr) error {
	packets, err := sealNativeDatagram(codec, assoc, frameType, targetGen, mtu, payload)
	if err != nil {
		return err
	}
	for _, packet := range packets {
		if _, err := conn.WriteToUDP(packet, dst); err != nil {
			return err
		}
	}
	return nil
}

func sealNativeDatagram(codec *nativeDatagramCodec, assoc uint32, frameType nativeFrameType, targetGen uint32, mtu int, payload []byte) ([][]byte, error) {
	if len(payload) > 65535 {
		return nil, errors.New("native UDP payload exceeds 65535 bytes")
	}
	chunk := mtu - codec.overhead()
	if chunk < 1 {
		return nil, errors.New("native UDP MTU is too small")
	}
	count := 0
	if len(payload) == 0 {
		count = 1
	} else {
		count = (len(payload) + chunk - 1) / chunk
	}
	if count > 65535 {
		return nil, errors.New("native UDP fragmentation overflow")
	}
	messageID := codec.newMessageID()
	packets := make([][]byte, 0, count)
	now := time.Now()
	for index := 0; index < count; index++ {
		start := index * chunk
		end := start + chunk
		if end > len(payload) {
			end = len(payload)
		}
		packet, err := codec.seal(nativePacket{
			assoc:       assoc,
			frameType:   frameType,
			sent:        now,
			targetGen:   targetGen,
			messageID:   messageID,
			fragIndex:   uint16(index),
			fragCount:   uint16(count),
			originalLen: uint16(len(payload)),
			payload:     payload[start:end],
		})
		if err != nil {
			return nil, err
		}
		if len(packet) > mtu {
			return nil, fmt.Errorf("native UDP packet %d exceeds MTU", len(packet))
		}
		packets = append(packets, packet)
	}
	return packets, nil
}

type queuedNativeDatagram struct {
	payload   []byte
	targetGen uint32
	queued    time.Time
}

type nativeSendQueue struct {
	send     func([]byte, uint32) error
	maxPack  int
	maxBytes int
	maxAge   time.Duration

	mu     sync.Mutex
	cond   *sync.Cond
	items  []queuedNativeDatagram
	bytes  int
	closed bool
	done   chan error
}

func newNativeSendQueue(cfg Config, send func([]byte, uint32) error) *nativeSendQueue {
	q := &nativeSendQueue{
		send:     send,
		maxPack:  cfg.UDPQueuePackets,
		maxBytes: cfg.UDPQueueBytes,
		maxAge:   time.Duration(cfg.UDPMaxQueueAge),
		done:     make(chan error, 1),
	}
	if q.maxPack <= 0 {
		q.maxPack = 32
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

func (q *nativeSendQueue) enqueue(payload []byte, targetGen uint32) error {
	now := time.Now()
	item := queuedNativeDatagram{
		payload:   append([]byte(nil), payload...),
		targetGen: targetGen,
		queued:    now,
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return io.ErrClosedPipe
	}
	q.expireLocked(now)
	for len(q.items) >= q.maxPack {
		q.dropOldestLocked("native_queue_full")
	}
	for q.bytes+len(item.payload) > q.maxBytes && len(q.items) > 0 {
		q.dropOldestLocked("native_queue_bytes")
	}
	if len(item.payload) > q.maxBytes {
		q.mu.Unlock()
		processUDPStats.recordDrop("native_packet_too_large")
		return nil
	}
	q.items = append(q.items, item)
	q.bytes += len(item.payload)
	processUDPStats.queueDepth.Add(1)
	q.cond.Signal()
	q.mu.Unlock()
	return nil
}

func (q *nativeSendQueue) expireLocked(now time.Time) {
	for len(q.items) > 0 && now.Sub(q.items[0].queued) > q.maxAge {
		q.dropOldestLocked("native_expired")
	}
}

func (q *nativeSendQueue) dropOldestLocked(reason string) {
	item := q.items[0]
	copy(q.items, q.items[1:])
	q.items = q.items[:len(q.items)-1]
	q.bytes -= len(item.payload)
	processUDPStats.queueDepth.Add(-1)
	processUDPStats.recordDrop(reason)
}

func (q *nativeSendQueue) run() {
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
		err := q.send(item.payload, item.targetGen)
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

func (q *nativeSendQueue) releaseAllLocked() {
	if len(q.items) > 0 {
		processUDPStats.queueDepth.Add(-int64(len(q.items)))
	}
	q.items = nil
	q.bytes = 0
}

func (q *nativeSendQueue) Close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *nativeSendQueue) Done() <-chan error {
	return q.done
}

type nativeControlSession struct {
	conn net.Conn

	writeMu sync.Mutex
	mu      sync.Mutex
	target  target
	gen     uint32
	pending map[uint32]chan struct{}
	closed  chan error
}

func newNativeControlSession(conn net.Conn) *nativeControlSession {
	c := &nativeControlSession{
		conn:    conn,
		pending: make(map[uint32]chan struct{}),
		closed:  make(chan error, 1),
	}
	go c.reader()
	return c
}

func (c *nativeControlSession) reader() {
	for {
		payload, err := readControlFrame(c.conn)
		if err != nil {
			select {
			case c.closed <- err:
			default:
			}
			return
		}
		if len(payload) != 5 || payload[0] != nativeControlAck {
			continue
		}
		gen := binary.BigEndian.Uint32(payload[1:5])
		c.mu.Lock()
		wait := c.pending[gen]
		delete(c.pending, gen)
		c.mu.Unlock()
		if wait != nil {
			close(wait)
		}
	}
}

func (c *nativeControlSession) setTarget(dst target) (uint32, error) {
	c.mu.Lock()
	if c.target == dst && c.gen != 0 {
		gen := c.gen
		c.mu.Unlock()
		return gen, nil
	}
	c.gen++
	gen := c.gen
	wait := make(chan struct{})
	c.pending[gen] = wait
	c.mu.Unlock()

	payload := make([]byte, 5)
	payload[0] = nativeControlTarget
	binary.BigEndian.PutUint32(payload[1:5], gen)
	payload = appendSocksAddr(payload, dst)
	if err := c.writeFrame(payload); err != nil {
		c.cancel(gen)
		return 0, err
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-wait:
		c.mu.Lock()
		c.target = dst
		c.mu.Unlock()
		return gen, nil
	case err := <-c.closed:
		c.cancel(gen)
		return 0, err
	case <-timer.C:
		c.cancel(gen)
		return 0, errors.New("native UDP target update timed out")
	}
}

func (c *nativeControlSession) cancel(gen uint32) {
	c.mu.Lock()
	delete(c.pending, gen)
	c.mu.Unlock()
}

func (c *nativeControlSession) currentTarget() (target, uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen == 0 {
		return target{}, 0, false
	}
	return c.target, c.gen, true
}

func (c *nativeControlSession) writeFrame(payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return writeControlFrame(c.conn, payload)
}

func writeControlFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > 65535 {
		return errors.New("invalid native control frame size")
	}
	buf := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(payload)))
	copy(buf[2:], payload)
	return writeFull(w, buf)
}

func readControlFrame(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n == 0 {
		return nil, errors.New("empty native control frame")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func nativeSOCKSFrame(dst target, payload []byte) []byte {
	frame := append([]byte{0, 0, 0}, appendSocksAddr(nil, dst)...)
	return append(frame, payload...)
}

func tryNativeEntryAssociation(
	stream net.Conn,
	client *net.UDPConn,
	session *tunnelSession,
	hub *nativeHub,
	cfg Config,
	ready func() error,
) (bool, error) {
	if hub == nil || session.codec == nil {
		return false, nil
	}
	a, err := negotiateNativeEntryAssociation(stream, session, hub, cfg)
	if err != nil {
		return false, err
	}
	if a == nil {
		return false, errors.New("exit rejected native UDP association")
	}
	defer hub.unregister(a)
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		return false, err
	}
	if status[0] != 0 {
		return false, errors.New("exit reported native UDP path unavailable")
	}
	if ready != nil {
		if err := ready(); err != nil {
			return false, err
		}
	}
	_ = stream.SetDeadline(time.Time{})
	return true, runNativeEntryAssociation(stream, client, a, hub)
}

func negotiateNativeEntryAssociation(
	stream net.Conn,
	session *tunnelSession,
	hub *nativeHub,
	cfg Config,
) (*nativeEntryAssociation, error) {
	_ = stream.SetDeadline(time.Now().Add(2 * time.Second))
	if err := writeFull(stream, []byte{2, cmdUDP, 0, 0}); err != nil {
		return nil, err
	}
	var status [5]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		return nil, err
	}
	if status[0] != 0 {
		return nil, nil
	}
	assocID := binary.BigEndian.Uint32(status[1:5])
	a := &nativeEntryAssociation{
		id:          assocID,
		codec:       session.codec,
		cfg:         cfg,
		in:          make(chan nativeReceivedDatagram, maxUDPBatchFrames*2),
		ready:       make(chan struct{}),
		reassembler: newNativeReassembler(time.Duration(cfg.UDPDatagramMaxAge), cfg.UDPDatagramMTU),
	}
	if !hub.register(a) {
		return nil, errors.New("duplicate native UDP association")
	}
	return a, nil
}

func probeNativeUDPSession(session *tunnelSession, hub *nativeHub, cfg Config, log *slog.Logger) {
	if !session.beginNativeUDPProbe() {
		return
	}
	log.Debug("native UDP probe starting", "native_cid", session.cid)
	stream, err := session.mux.Open()
	if err != nil {
		session.disableNativeUDP()
		log.Warn("native UDP probe failed", "native_cid", session.cid, "stage", "open control stream", "error", err)
		return
	}
	defer stream.Close()
	a, err := negotiateNativeEntryAssociation(stream, session, hub, cfg)
	if err != nil || a == nil {
		session.disableNativeUDP()
		if err == nil {
			err = errors.New("exit rejected native UDP association")
		}
		log.Warn("native UDP probe failed", "native_cid", session.cid, "stage", "association negotiation", "error", err)
		return
	}
	defer hub.unregister(a)
	var ready [1]byte
	if _, err := io.ReadFull(stream, ready[:]); err != nil || ready[0] != 0 {
		session.disableNativeUDP()
		if err == nil {
			err = errors.New("exit reported native UDP path unavailable")
		}
		log.Warn("native UDP probe failed", "native_cid", session.cid, "stage", "path validation", "error", err)
		return
	}
	session.setNativeUDPStatus(nativeUDPAvailable)
	log.Info("native UDP probe succeeded", "native_cid", session.cid)
}

func runNativeEntryAssociation(control net.Conn, client *net.UDPConn, a *nativeEntryAssociation, hub *nativeHub) error {
	processUDPStats.activeAssociations.Add(1)
	defer processUDPStats.activeAssociations.Add(-1)
	ident := newNativeControlSession(control)
	var clientPeerMu sync.Mutex
	var clientPeer *net.UDPAddr
	done := make(chan struct{})
	defer close(done)

	sendQueue := newNativeSendQueue(a.cfg, func(payload []byte, targetGen uint32) error {
		dst := a.destination()
		if dst == nil {
			return errors.New("native UDP peer is unavailable")
		}
		if err := sendNativeDatagram(hub.conn, a.codec, a.id, nativeData, targetGen, a.cfg.UDPDatagramMTU, payload, dst); err != nil {
			return err
		}
		processUDPStats.nativePacketsEntry.Add(1)
		processUDPStats.nativeBytesEntry.Add(uint64(len(payload)))
		return nil
	})
	defer sendQueue.Close()

	result := make(chan error, 5)
	stop := func(err error) {
		if err == nil {
			err = io.EOF
		}
		select {
		case result <- err:
		default:
		}
	}
	go func() { stop(<-sendQueue.Done()) }()
	go func() {
		select {
		case err := <-ident.closed:
			stop(err)
		case <-a.ready:
		}
	}()

	go func() {
		buf := make([]byte, maxUDPFrame)
		for {
			n, source, err := client.ReadFromUDP(buf)
			if err != nil {
				stop(err)
				return
			}
			dst, offset, err := parseSocksDatagram(buf[:n])
			if err != nil {
				processUDPStats.recordDrop("invalid_socks")
				continue
			}
			clientPeerMu.Lock()
			clientPeer = &net.UDPAddr{IP: append(net.IP(nil), source.IP...), Port: source.Port, Zone: source.Zone}
			clientPeerMu.Unlock()
			gen, err := ident.setTarget(dst)
			if err != nil {
				processUDPStats.recordDrop("native_target_update")
				stop(err)
				return
			}
			if err := sendQueue.enqueue(buf[offset:n], gen); err != nil {
				stop(err)
				return
			}
		}
	}()

	go func() {
		for {
			select {
			case item := <-a.in:
				dst, currentGen, ok := ident.currentTarget()
				if !ok || currentGen != item.targetGen {
					processUDPStats.recordDrop("native_target_generation")
					continue
				}
				clientPeerMu.Lock()
				peer := clientPeer
				clientPeerMu.Unlock()
				if peer == nil {
					processUDPStats.recordDrop("client_peer_missing")
					continue
				}
				frame := nativeSOCKSFrame(dst, item.payload)
				if _, err := client.WriteToUDP(frame, peer); err != nil {
					processUDPStats.recordDrop("client_write")
				}
			case <-done:
				return
			}
		}
	}()

	cleanup := time.NewTicker(25 * time.Millisecond)
	defer cleanup.Stop()
	keepalive := time.Duration(a.cfg.UDPKeepAlive)
	if keepalive <= 0 {
		keepalive = 20 * time.Second
	}
	keepTicker := time.NewTicker(keepalive / 2)
	defer keepTicker.Stop()
	for {
		select {
		case err := <-result:
			_ = control.Close()
			_ = client.Close()
			return err
		case now := <-cleanup.C:
			if expired := a.reassembler.expire(now); expired > 0 {
				for range expired {
					processUDPStats.recordDrop("native_reassembly_expired")
				}
			}
		case <-keepTicker.C:
			dst := a.destination()
			if dst == nil {
				continue
			}
			if err := sendNativeControl(hub.conn, a.codec, a.id, nativeHello, dst, 0); err != nil {
				processUDPStats.recordDrop("native_keepalive_failed")
			}
		}
	}
}

type nativeExitAssociation struct {
	control     net.Conn
	carrier     exitUDPTransport
	codec       *nativeDatagramCodec
	cfg         Config
	id          uint32
	server      target
	transport   exitUDPTransport
	ready       chan struct{}
	readyOnce   sync.Once
	reassembler *nativeReassembler

	serverMu  sync.RWMutex
	targetMu  sync.RWMutex
	target    target
	targetGen uint32
}

func udpExitNative(
	control net.Conn,
	cfg Config,
	sb *singBoxRuntime,
	codec *nativeDatagramCodec,
	log *slog.Logger,
) error {
	if codec == nil {
		_, _ = control.Write([]byte{1})
		return errors.New("native UDP capability is unavailable")
	}
	log.Debug("native UDP exit association starting", "native_cid", codec.cid)
	carrier, err := newNativeCarrierTransport(cfg, sb)
	if err != nil {
		_, _ = control.Write([]byte{1})
		return fmt.Errorf("native UDP carrier SOCKS association: %w", err)
	}
	defer carrier.Close()
	log.Debug("native UDP exit carrier ready", "native_cid", codec.cid)
	server, err := udpAddressTarget(cfg.Server)
	if err != nil {
		_, _ = control.Write([]byte{1})
		return err
	}
	transport, err := newExitUDPTransport(cfg, sb)
	if err != nil {
		_, _ = control.Write([]byte{1})
		return err
	}
	defer transport.Close()
	log.Debug("native UDP target transport ready", "native_cid", codec.cid)
	id, err := randomAssociationID()
	if err != nil {
		_, _ = control.Write([]byte{1})
		return err
	}
	a := &nativeExitAssociation{
		control:     control,
		carrier:     carrier,
		codec:       codec,
		cfg:         cfg,
		id:          id,
		server:      server,
		transport:   transport,
		ready:       make(chan struct{}),
		reassembler: newNativeReassembler(time.Duration(cfg.UDPDatagramMaxAge), cfg.UDPDatagramMTU),
	}
	response := make([]byte, 5)
	binary.BigEndian.PutUint32(response[1:5], id)
	if err := writeFull(control, response); err != nil {
		return err
	}
	log.Debug("native UDP association announced", "native_cid", codec.cid, "association", id)

	processUDPStats.activeAssociations.Add(1)
	defer processUDPStats.activeAssociations.Add(-1)
	result := make(chan error, 5)
	stop := func(err error) {
		if err == nil {
			err = io.EOF
		}
		select {
		case result <- err:
		default:
		}
	}
	toTarget := newExitUDPSendQueue(a.cfg, func(dst target, payload []byte) error {
		return a.transport.Send(dst, payload)
	})
	defer toTarget.Close()
	go func() { stop(<-toTarget.Done()) }()
	go a.receiveLoop(stop, toTarget)
	go a.targetReceiveLoop(stop)
	go a.controlLoop(stop)
	go a.probeLoop(stop)

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-a.ready:
		if err := writeFull(control, []byte{0}); err != nil {
			return err
		}
		log.Info("native UDP exit association ready", "native_cid", codec.cid, "association", id)
	case err := <-result:
		_ = writeFull(control, []byte{1})
		return fmt.Errorf("native UDP path setup: %w", err)
	case <-timer.C:
		_ = writeFull(control, []byte{1})
		log.Warn("native UDP exit path probe timed out", "native_cid", codec.cid, "association", id)
		return errors.New("native UDP path probe timed out")
	}

	cleanup := time.NewTicker(25 * time.Millisecond)
	defer cleanup.Stop()
	keepalive := time.Duration(cfg.UDPKeepAlive)
	if keepalive <= 0 {
		keepalive = 20 * time.Second
	}
	keepTicker := time.NewTicker(keepalive / 2)
	defer keepTicker.Stop()
	for {
		select {
		case err := <-result:
			return err
		case now := <-cleanup.C:
			if expired := a.reassembler.expire(now); expired > 0 {
				for range expired {
					processUDPStats.recordDrop("native_reassembly_expired")
				}
			}
		case <-keepTicker.C:
			if err := a.sendTargetKeepAlive(); err != nil {
				processUDPStats.recordDrop("keepalive_failed")
			}
		}
	}
}

func randomAssociationID() (uint32, error) {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint32(b[:])
		if id != 0 {
			return id, nil
		}
	}
}

func (a *nativeExitAssociation) probeLoop(stop func(error)) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	probePayload := make([]byte, a.cfg.UDPDatagramMTU-a.codec.overhead())
	if len(probePayload) < 1 {
		probePayload = []byte{0}
	}
	for {
		select {
		case <-a.ready:
			return
		case <-ticker.C:
			if err := a.sendControl(nativeHello, 0); err != nil {
				stop(err)
				return
			}
			if err := a.sendDatagram(nativeProbe, 0, probePayload); err != nil {
				stop(err)
				return
			}
		}
	}
}

func (a *nativeExitAssociation) receiveLoop(stop func(error), toTarget *exitUDPSendQueue) {
	buf := make([]byte, 65535)
	for {
		source, n, err := a.carrier.Receive(buf)
		if err != nil {
			stop(err)
			return
		}
		packet, err := a.codec.open(buf[:n])
		if err != nil {
			processUDPStats.recordDrop("native_auth")
			continue
		}
		if packet.assoc != a.id {
			processUDPStats.recordDrop("native_association_mismatch")
			continue
		}
		if nativeDatagramStale(packet, time.Now(), time.Duration(a.cfg.UDPDatagramMaxAge)) {
			processUDPStats.recordDrop("native_stale")
			continue
		}
		a.serverMu.Lock()
		a.server = source
		a.serverMu.Unlock()
		switch packet.frameType {
		case nativeHello, nativeProbe:
			if err := a.sendControl(nativeAck, uint16(len(packet.payload))); err != nil {
				processUDPStats.recordDrop("native_ack_failed")
			}
			a.readyOnce.Do(func() { close(a.ready) })
		case nativeAck:
			a.readyOnce.Do(func() { close(a.ready) })
		case nativeData:
			payload, err := a.reassembler.add(packet, time.Now())
			if err != nil {
				processUDPStats.recordDrop("native_reassembly")
				continue
			}
			if payload == nil {
				continue
			}
			a.targetMu.RLock()
			dst, gen := a.target, a.targetGen
			a.targetMu.RUnlock()
			if gen == 0 || gen != packet.targetGen {
				processUDPStats.recordDrop("native_target_generation")
				continue
			}
			processUDPStats.nativePacketsEntry.Add(1)
			processUDPStats.nativeBytesEntry.Add(uint64(len(payload)))
			if err := toTarget.enqueue(dst, payload); err != nil {
				stop(err)
				return
			}
		}
	}
}

func (a *nativeExitAssociation) targetReceiveLoop(stop func(error)) {
	buf := make([]byte, maxUDPFrame)
	for {
		_, n, err := a.transport.Receive(buf)
		if err != nil {
			stop(err)
			return
		}
		if n == 0 {
			continue
		}
		a.targetMu.RLock()
		gen := a.targetGen
		a.targetMu.RUnlock()
		if gen == 0 {
			processUDPStats.recordDrop("native_target_missing")
			continue
		}
		if err := a.sendDatagram(nativeData, gen, buf[:n]); err != nil {
			stop(err)
			return
		}
		processUDPStats.nativePacketsExit.Add(1)
		processUDPStats.nativeBytesExit.Add(uint64(n))
	}
}

func (a *nativeExitAssociation) carrierTarget() target {
	a.serverMu.RLock()
	defer a.serverMu.RUnlock()
	return a.server
}

func (a *nativeExitAssociation) sendControl(frameType nativeFrameType, payloadLen uint16) error {
	packet, err := sealNativeControl(a.codec, a.id, frameType, payloadLen)
	if err != nil {
		return err
	}
	return a.carrier.Send(a.carrierTarget(), packet)
}

func (a *nativeExitAssociation) sendDatagram(frameType nativeFrameType, targetGen uint32, payload []byte) error {
	packets, err := sealNativeDatagram(
		a.codec,
		a.id,
		frameType,
		targetGen,
		a.cfg.UDPDatagramMTU,
		payload,
	)
	if err != nil {
		return err
	}
	dst := a.carrierTarget()
	for _, packet := range packets {
		if err := a.carrier.Send(dst, packet); err != nil {
			return err
		}
	}
	return nil
}

func udpAddressTarget(address string) (target, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return target{}, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || host == "" {
		return target{}, errors.New("invalid UDP address")
	}
	return target{Host: host, Port: uint16(port)}, nil
}

func (a *nativeExitAssociation) controlLoop(stop func(error)) {
	for {
		payload, err := readControlFrame(a.control)
		if err != nil {
			stop(err)
			return
		}
		if len(payload) < 5 || payload[0] != nativeControlTarget {
			continue
		}
		gen := binary.BigEndian.Uint32(payload[1:5])
		reader := &sliceReader{payload: payload[5:]}
		dst, err := readTarget(reader)
		if err != nil {
			processUDPStats.recordDrop("native_target_invalid")
			continue
		}
		a.targetMu.Lock()
		a.target = dst
		a.targetGen = gen
		a.targetMu.Unlock()
		ack := make([]byte, 5)
		ack[0] = nativeControlAck
		binary.BigEndian.PutUint32(ack[1:5], gen)
		if err := writeControlFrame(a.control, ack); err != nil {
			stop(err)
			return
		}
	}
}

func (a *nativeExitAssociation) sendTargetKeepAlive() error {
	a.targetMu.RLock()
	dst, gen := a.target, a.targetGen
	a.targetMu.RUnlock()
	if gen == 0 {
		return nil
	}
	return a.transport.Send(dst, nil)
}
