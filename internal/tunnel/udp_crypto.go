package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const datagramMagic = "RT"

type replayWindow struct {
	mu      sync.Mutex
	highest uint64
	bits    uint64
	init    bool
}

func (w *replayWindow) accept(n uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.init {
		w.init = true
		w.highest = n
		w.bits = 1
		return true
	}
	if n > w.highest {
		d := n - w.highest
		if d >= 64 {
			w.bits = 1
		} else {
			w.bits = (w.bits << d) | 1
		}
		w.highest = n
		return true
	}
	d := w.highest - n
	if d >= 64 || w.bits&(uint64(1)<<d) != 0 {
		return false
	}
	w.bits |= uint64(1) << d
	return true
}

type datagramCodec struct {
	aead   cipher.AEAD
	window replayWindow
	mu     sync.Mutex
	seq    uint64
}

func newDatagramCodec(t *tls.Conn) (*datagramCodec, error) {
	st := t.ConnectionState()
	key, e := st.ExportKeyingMaterial("return-tunnel/1 udp", nil, 32)
	if e != nil {
		return nil, e
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	return &datagramCodec{aead: a}, nil
}
func (c *datagramCodec) seal(assoc uint32, p []byte) ([]byte, error) {
	c.mu.Lock()
	c.seq++
	seq := c.seq
	c.mu.Unlock()
	nonce := make([]byte, c.aead.NonceSize())
	if len(nonce) >= 8 {
		binary.BigEndian.PutUint64(nonce[len(nonce)-8:], seq)
	}
	hdr := make([]byte, 2+1+4+8+len(nonce))
	copy(hdr, datagramMagic)
	hdr[2] = 1
	binary.BigEndian.PutUint32(hdr[3:7], assoc)
	binary.BigEndian.PutUint64(hdr[7:15], seq)
	copy(hdr[15:], nonce)
	ct := c.aead.Seal(nil, nonce, p, hdr[:15])
	return append(hdr, ct...), nil
}
func (c *datagramCodec) open(b []byte) (uint32, []byte, error) {
	if len(b) < 15+c.aead.NonceSize()+c.aead.Overhead() || string(b[:2]) != datagramMagic || b[2] != 1 {
		return 0, nil, errors.New("invalid datagram frame")
	}
	assoc := binary.BigEndian.Uint32(b[3:7])
	seq := binary.BigEndian.Uint64(b[7:15])
	n := c.aead.NonceSize()
	nonce := b[15 : 15+n]
	p, e := c.aead.Open(nil, nonce, b[15+n:], b[:15])
	if e != nil {
		return 0, nil, e
	}
	if !c.window.accept(seq) {
		return 0, nil, errors.New("replayed datagram")
	}
	return assoc, p, e
}
func writeEncrypted(w io.Writer, c *datagramCodec, assoc uint32, p []byte) error {
	b, e := c.seal(assoc, p)
	if e != nil {
		return e
	}
	if len(b) > 65535 {
		return errors.New("encrypted datagram too large")
	}
	var h [2]byte
	binary.BigEndian.PutUint16(h[:], uint16(len(b)))
	if _, e = w.Write(h[:]); e != nil {
		return e
	}
	_, e = w.Write(b)
	return e
}
func readEncrypted(r io.Reader, c *datagramCodec) (uint32, []byte, error) {
	var h [2]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return 0, nil, e
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n < 1 || n > 65535 {
		return 0, nil, errors.New("bad encrypted datagram size")
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return 0, nil, e
	}
	return c.open(b)
}
