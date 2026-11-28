package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	nativeDatagramVersion byte = 2
	nativeHeaderLen            = 52
	nativeMagic                = "RTU2"
)

type nativeFrameType byte

const (
	nativeHello nativeFrameType = 1
	nativeProbe nativeFrameType = 2
	nativeAck   nativeFrameType = 3
	nativeData  nativeFrameType = 4
)

type nativePacket struct {
	assoc       uint32
	frameType   nativeFrameType
	seq         uint64
	sent        time.Time
	targetGen   uint32
	messageID   uint64
	fragIndex   uint16
	fragCount   uint16
	originalLen uint16
	payload     []byte
}

type nativeDatagramCodec struct {
	cid uint64
	tx  cipher.AEAD
	rx  cipher.AEAD

	txMu      sync.Mutex
	nextSeq   uint64
	nextMsgID uint64
	rxWindow  replayWindow
}

func nativeKey(secret []byte, label string) []byte {
	h := hmac.New(sha256.New, secret)
	_, _ = h.Write([]byte(label))
	return h.Sum(nil)
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func newNativeDatagramCodec(t *tls.Conn, entrySide bool) (*nativeDatagramCodec, error) {
	state := t.ConnectionState()
	secret, err := state.ExportKeyingMaterial("return-tunnel/2 udp carrier", nil, 32)
	if err != nil {
		return nil, err
	}
	return newNativeDatagramCodecFromSecret(secret, entrySide)
}

func newNativeDatagramCodecFromSecret(secret []byte, entrySide bool) (*nativeDatagramCodec, error) {
	txLabel, rxLabel := "entry-to-exit", "exit-to-entry"
	if !entrySide {
		txLabel, rxLabel = rxLabel, txLabel
	}
	tx, err := newAEAD(nativeKey(secret, txLabel))
	if err != nil {
		return nil, err
	}
	rx, err := newAEAD(nativeKey(secret, rxLabel))
	if err != nil {
		return nil, err
	}
	idKey := nativeKey(secret, "connection-id")
	return &nativeDatagramCodec{
		cid: binary.BigEndian.Uint64(idKey[:8]),
		tx:  tx,
		rx:  rx,
	}, nil
}

func (c *nativeDatagramCodec) overhead() int {
	return nativeHeaderLen + c.tx.Overhead()
}

func (c *nativeDatagramCodec) newMessageID() uint64 {
	c.txMu.Lock()
	c.nextMsgID++
	id := c.nextMsgID
	c.txMu.Unlock()
	return id
}

func (c *nativeDatagramCodec) seal(p nativePacket) ([]byte, error) {
	if p.assoc == 0 {
		return nil, errors.New("native UDP association ID is zero")
	}
	if p.frameType < nativeHello || p.frameType > nativeData {
		return nil, errors.New("invalid native UDP frame type")
	}
	c.txMu.Lock()
	c.nextSeq++
	if p.messageID == 0 {
		c.nextMsgID++
		p.messageID = c.nextMsgID
	}
	p.seq = c.nextSeq
	c.txMu.Unlock()
	if p.sent.IsZero() {
		p.sent = time.Now()
	}
	hdr := make([]byte, nativeHeaderLen)
	copy(hdr[:4], nativeMagic)
	binary.BigEndian.PutUint64(hdr[4:12], c.cid)
	binary.BigEndian.PutUint32(hdr[12:16], p.assoc)
	hdr[16] = byte(p.frameType)
	hdr[17] = nativeDatagramVersion
	binary.BigEndian.PutUint64(hdr[18:26], p.seq)
	binary.BigEndian.PutUint64(hdr[26:34], uint64(p.sent.UnixNano()))
	binary.BigEndian.PutUint32(hdr[34:38], p.targetGen)
	binary.BigEndian.PutUint64(hdr[38:46], p.messageID)
	binary.BigEndian.PutUint16(hdr[46:48], p.fragIndex)
	binary.BigEndian.PutUint16(hdr[48:50], p.fragCount)
	binary.BigEndian.PutUint16(hdr[50:52], p.originalLen)
	nonce := nativeNonce(p.seq)
	return c.tx.Seal(hdr, nonce, p.payload, hdr), nil
}

func nativeNonce(seq uint64) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func peekNativeCID(b []byte) (uint64, error) {
	if len(b) < nativeHeaderLen || string(b[:4]) != nativeMagic {
		return 0, errors.New("invalid native UDP datagram")
	}
	return binary.BigEndian.Uint64(b[4:12]), nil
}

func (c *nativeDatagramCodec) open(b []byte) (nativePacket, error) {
	var p nativePacket
	if len(b) < c.overhead() {
		return p, errors.New("short native UDP datagram")
	}
	if string(b[:4]) != nativeMagic || b[17] != nativeDatagramVersion {
		return p, errors.New("invalid native UDP header")
	}
	if binary.BigEndian.Uint64(b[4:12]) != c.cid {
		return p, errors.New("native UDP connection mismatch")
	}
	p.assoc = binary.BigEndian.Uint32(b[12:16])
	if p.assoc == 0 {
		return p, errors.New("native UDP association ID is zero")
	}
	p.frameType = nativeFrameType(b[16])
	if p.frameType < nativeHello || p.frameType > nativeData {
		return p, errors.New("invalid native UDP frame type")
	}
	p.seq = binary.BigEndian.Uint64(b[18:26])
	if p.seq == 0 {
		return p, errors.New("invalid native UDP sequence")
	}
	sentNanos := int64(binary.BigEndian.Uint64(b[26:34]))
	p.sent = time.Unix(0, sentNanos)
	p.targetGen = binary.BigEndian.Uint32(b[34:38])
	p.messageID = binary.BigEndian.Uint64(b[38:46])
	p.fragIndex = binary.BigEndian.Uint16(b[46:48])
	p.fragCount = binary.BigEndian.Uint16(b[48:50])
	p.originalLen = binary.BigEndian.Uint16(b[50:52])
	payload, err := c.rx.Open(nil, nativeNonce(p.seq), b[nativeHeaderLen:], b[:nativeHeaderLen])
	if err != nil {
		return p, err
	}
	if !c.rxWindow.accept(p.seq) {
		return p, errors.New("replayed native UDP datagram")
	}
	p.payload = payload
	return p, nil
}

func nativeDatagramStale(p nativePacket, now time.Time, maxAge time.Duration) bool {
	if p.sent.IsZero() {
		return true
	}
	age := now.Sub(p.sent)
	// Permit modest clock skew while still rejecting clearly future timestamps.
	return age > maxAge || age < -5*time.Second
}

type nativePart struct {
	payload []byte
	seen    bool
}

type nativeAssembly struct {
	parts     []nativePart
	created   time.Time
	lastSeen  time.Time
	original  uint16
	fragments uint16
}

type nativeReassembler struct {
	mu      sync.Mutex
	maxAge  time.Duration
	maxPart int
	items   map[uint64]*nativeAssembly
}

func newNativeReassembler(maxAge time.Duration, mtu int) *nativeReassembler {
	if maxAge <= 0 {
		maxAge = 500 * time.Millisecond
	}
	chunk := mtu - nativeHeaderLen - 16
	if chunk < 1 {
		chunk = 1
	}
	maxPart := (65535 + chunk - 1) / chunk
	return &nativeReassembler{
		maxAge:  maxAge,
		maxPart: maxPart,
		items:   make(map[uint64]*nativeAssembly),
	}
}

func (r *nativeReassembler) add(p nativePacket, now time.Time) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireLocked(now)
	if p.fragCount == 0 || p.fragIndex >= p.fragCount || int(p.fragCount) > r.maxPart {
		return nil, errors.New("invalid native UDP fragment metadata")
	}
	if p.originalLen == 0 {
		if p.fragCount != 1 || len(p.payload) != 0 {
			return nil, errors.New("invalid empty native UDP fragment")
		}
		return []byte{}, nil
	}
	item := r.items[p.messageID]
	if item == nil {
		item = &nativeAssembly{
			parts:     make([]nativePart, int(p.fragCount)),
			created:   now,
			original:  p.originalLen,
			fragments: p.fragCount,
		}
		r.items[p.messageID] = item
	}
	if item.original != p.originalLen || item.fragments != p.fragCount {
		delete(r.items, p.messageID)
		return nil, errors.New("inconsistent native UDP fragments")
	}
	if item.parts[p.fragIndex].seen {
		delete(r.items, p.messageID)
		return nil, errors.New("duplicate native UDP fragment")
	}
	item.parts[p.fragIndex] = nativePart{
		payload: append([]byte(nil), p.payload...),
		seen:    true,
	}
	item.lastSeen = now
	for _, part := range item.parts {
		if !part.seen {
			return nil, nil
		}
	}
	var joined []byte
	for _, part := range item.parts {
		joined = append(joined, part.payload...)
	}
	delete(r.items, p.messageID)
	if len(joined) != int(item.original) {
		return nil, fmt.Errorf("native UDP datagram length mismatch: got %d want %d", len(joined), item.original)
	}
	return joined, nil
}

func (r *nativeReassembler) expire(now time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.expireLocked(now)
}

func (r *nativeReassembler) expireLocked(now time.Time) int {
	expired := 0
	for id, item := range r.items {
		last := item.lastSeen
		if last.IsZero() {
			last = item.created
		}
		if now.Sub(last) > r.maxAge {
			delete(r.items, id)
			expired++
		}
	}
	return expired
}
