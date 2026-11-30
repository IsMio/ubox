package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

type target struct {
	Host string
	Port uint16
}

func parseTargetHostPort(value string) (target, error) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return target{}, err
	}
	if host == "" {
		return target{}, errors.New("target host is empty")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return target{}, errors.New("invalid target port")
	}
	return target{Host: host, Port: uint16(port)}, nil
}

func readTarget(r io.Reader) (target, error) {
	var atyp [1]byte
	if _, e := io.ReadFull(r, atyp[:]); e != nil {
		return target{}, e
	}
	return readTargetATYP(r, atyp[0])
}
func readTargetATYP(r io.Reader, atyp byte) (target, error) {
	var host string
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, e := io.ReadFull(r, b); e != nil {
			return target{}, e
		}
		host = net.IP(b).String()
	case 3:
		var n [1]byte
		if _, e := io.ReadFull(r, n[:]); e != nil {
			return target{}, e
		}
		b := make([]byte, int(n[0]))
		if _, e := io.ReadFull(r, b); e != nil {
			return target{}, e
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, e := io.ReadFull(r, b); e != nil {
			return target{}, e
		}
		host = net.IP(b).String()
	default:
		return target{}, errors.New("unsupported address type")
	}
	var p [2]byte
	if _, e := io.ReadFull(r, p[:]); e != nil {
		return target{}, e
	}
	return target{host, binary.BigEndian.Uint16(p[:])}, nil
}
func writeTarget(w io.Writer, t target) error {
	ip := net.ParseIP(t.Host)
	if ip == nil {
		if len(t.Host) > 255 {
			return errors.New("domain too long")
		}
		if _, e := w.Write([]byte{3, byte(len(t.Host))}); e != nil {
			return e
		}
		if _, e := io.WriteString(w, t.Host); e != nil {
			return e
		}
	} else if v4 := ip.To4(); v4 != nil {
		if _, e := w.Write(append([]byte{1}, v4...)); e != nil {
			return e
		}
	} else {
		if _, e := w.Write(append([]byte{4}, ip.To16()...)); e != nil {
			return e
		}
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], t.Port)
	_, e := w.Write(p[:])
	return e
}
func socksDial(proxy string, t target) (net.Conn, error) {
	return socksDialTimeout(proxy, t, 10*time.Second)
}

func socksDialTimeout(proxy string, t target, timeout time.Duration) (net.Conn, error) {
	c, e := net.DialTimeout("tcp", proxy, timeout)
	if e != nil {
		return nil, e
	}
	fail := func(err error) (net.Conn, error) { c.Close(); return nil, err }
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, e = c.Write([]byte{5, 1, 0}); e != nil {
		return fail(e)
	}
	var r [2]byte
	if _, e = io.ReadFull(c, r[:]); e != nil {
		return fail(e)
	}
	if r != [2]byte{5, 0} {
		return fail(errors.New("SOCKS5 proxy rejected no-auth method"))
	}
	if _, e = c.Write([]byte{5, 1, 0}); e != nil {
		return fail(e)
	}
	if e = writeTarget(c, t); e != nil {
		return fail(e)
	}
	var h [4]byte
	if _, e = io.ReadFull(c, h[:]); e != nil {
		return fail(e)
	}
	if h[1] != 0 {
		return fail(fmt.Errorf("SOCKS5 connect failed: %d", h[1]))
	}
	if e = readTargetPort(c, h[3]); e != nil {
		return fail(e)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}
func readTargetPort(r io.Reader, atyp byte) error {
	var n int
	switch atyp {
	case 1:
		n = 4
	case 4:
		n = 16
	case 3:
		var b [1]byte
		if _, e := io.ReadFull(r, b[:]); e != nil {
			return e
		}
		n = int(b[0])
	default:
		return errors.New("invalid SOCKS5 reply address")
	}
	b := make([]byte, n+2)
	_, e := io.ReadFull(r, b)
	return e
}

func socksUDPExchange(proxy string, dst target, payload []byte, timeout time.Duration) ([]byte, error) {
	c, e := net.DialTimeout("tcp", proxy, timeout)
	if e != nil {
		return nil, e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, e = c.Write([]byte{5, 1, 0}); e != nil {
		return nil, e
	}
	var method [2]byte
	if _, e = io.ReadFull(c, method[:]); e != nil {
		return nil, e
	}
	if method != [2]byte{5, 0} {
		return nil, errors.New("SOCKS5 UDP proxy requires unsupported auth")
	}
	if _, e = c.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); e != nil {
		return nil, e
	}
	var h [4]byte
	if _, e = io.ReadFull(c, h[:]); e != nil {
		return nil, e
	}
	if h[0] != 5 || h[1] != 0 || h[2] != 0 {
		return nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE failed: %d", h[1])
	}
	addr, e := readTargetATYP(c, h[3])
	if e != nil {
		return nil, e
	}
	if addr.Host == "0.0.0.0" || addr.Host == "::" {
		remote, ok := c.RemoteAddr().(*net.TCPAddr)
		if !ok {
			return nil, errors.New("invalid SOCKS5 relay address")
		}
		addr.Host = remote.IP.String()
	}
	relay, e := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(addr.Host), Port: int(addr.Port)})
	if e != nil {
		return nil, e
	}
	defer relay.Close()
	_ = relay.SetDeadline(time.Now().Add(timeout))
	frame := append([]byte{0, 0, 0}, appendSocksAddr(nil, dst)...)
	frame = append(frame, payload...)
	if _, e = relay.Write(frame); e != nil {
		return nil, e
	}
	buf := make([]byte, 65535)
	n, e := relay.Read(buf)
	if e != nil {
		return nil, e
	}
	reply, off, e := parseSocksDatagram(buf[:n])
	if e != nil {
		return nil, e
	}
	_ = reply
	return append([]byte(nil), buf[off:n]...), nil
}

func directUDPExchange(dst target, payload []byte, timeout time.Duration) ([]byte, error) {
	c, e := net.DialTimeout(
		"udp",
		net.JoinHostPort(dst.Host, fmt.Sprint(dst.Port)),
		timeout,
	)
	if e != nil {
		return nil, e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, e = c.Write(payload); e != nil {
		return nil, e
	}
	buf := make([]byte, 65535)
	n, e := c.Read(buf)
	if e != nil {
		return nil, e
	}
	return append([]byte(nil), buf[:n]...), nil
}
