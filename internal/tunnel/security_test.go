package tunnel

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	for _, n := range []uint64{10, 8, 9} {
		if !w.accept(n) {
			t.Fatalf("sequence %d should be accepted", n)
		}
	}
	for _, n := range []uint64{9, 8} {
		if w.accept(n) {
			t.Fatalf("sequence %d should be rejected", n)
		}
	}
	if !w.accept(1) {
		t.Fatal("in-window out-of-order packet should be accepted")
	}
	if w.accept(1) {
		t.Fatal("duplicate should be rejected")
	}
	if !w.accept(100) || w.accept(10) {
		t.Fatal("window must advance and reject stale packets")
	}
}
func TestAppHandshake(t *testing.T) {
	a, b := net.Pipe()
	token := "0123456789abcdef0123456789abcdef"
	done := make(chan error, 1)
	go func() { done <- appHandshake(b, token, true) }()
	if e := appHandshake(a, token, false); e != nil {
		t.Fatal(e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	a.Close()
	b.Close()
}
func TestHandshakeRejectsReplay(t *testing.T) {
	token := []byte("0123456789abcdef0123456789abcdef")
	msg := make([]byte, 48+len(token))
	copy(msg[:4], "RTN1")
	binary.BigEndian.PutUint64(msg[4:12], uint64(time.Now().Unix()))
	for i := 12; i < 46; i++ {
		msg[i] = byte(i)
	}
	binary.BigEndian.PutUint16(msg[46:48], uint16(len(token)))
	copy(msg[48:], token)
	for attempt := 0; attempt < 2; attempt++ {
		a, b := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- appHandshake(b, string(token), true) }()
		go func() { _, _ = a.Write(msg) }()
		if attempt == 0 {
			var ack [4]byte
			if _, e := io.ReadFull(a, ack[:]); e != nil {
				t.Fatal(e)
			}
		}
		e := <-done
		if attempt == 0 && e != nil {
			t.Fatal(e)
		}
		if attempt == 1 && e == nil {
			t.Fatal("expected replay rejection")
		}
		a.Close()
		b.Close()
	}
}
