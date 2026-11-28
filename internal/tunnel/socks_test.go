package tunnel

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestSOCKSUDPAssociateRoundTrip(t *testing.T) {
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, e := udp.ReadFromUDP(buf)
			if e != nil {
				return
			}
			_, _ = udp.WriteToUDP(buf[:n], a)
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var h [3]byte
				if _, e := io.ReadFull(c, h[:]); e != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				var r [4]byte
				if _, e := io.ReadFull(c, r[:]); e != nil || r[1] != 3 {
					return
				}
				var tail [6]byte
				if _, e := io.ReadFull(c, tail[:]); e != nil {
					return
				}
				a := udp.LocalAddr().(*net.UDPAddr)
				reply := []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
				binary.BigEndian.PutUint16(reply[8:], uint16(a.Port))
				_, _ = c.Write(reply)
				buf := make([]byte, 32)
				n, peer, e := udp.ReadFromUDP(buf)
				if e == nil {
					_, _ = udp.WriteToUDP(buf[:n], peer)
				}
			}(c)
		}
	}()
	got, err := socksUDPExchange(ln.Addr().String(), target{Host: "127.0.0.1", Port: uint16(udp.LocalAddr().(*net.UDPAddr).Port)}, []byte("udp-round-trip"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "udp-round-trip" {
		t.Fatalf("unexpected UDP reply %q", got)
	}
}
func TestParseSocksDatagramPayloadOffset(t *testing.T) {
	frame := []byte{0, 0, 0, 1, 127, 0, 0, 1, 0x12, 0x34, 'x', 'y'}
	dst, off, err := parseSocksDatagram(frame)
	if err != nil {
		t.Fatal(err)
	}
	if dst.Host != "127.0.0.1" || dst.Port != 0x1234 {
		t.Fatalf("unexpected destination: %+v", dst)
	}
	if string(frame[off:]) != "xy" {
		t.Fatalf("wrong payload offset %d", off)
	}
}
