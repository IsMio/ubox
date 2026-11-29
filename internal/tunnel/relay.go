package tunnel

import (
	"encoding/binary"
	"errors"
	"github.com/hashicorp/yamux"
	"io"
	"log/slog"
	"net"
)

const (
	cmdConnect  byte = 1
	cmdUDP      byte = 2
	cmdPing     byte = 3
	maxDatagram      = 65507
)

func serveMux(m *yamux.Session, proxy string, cfg Config, log *slog.Logger) {
	var sem = make(chan struct{}, cfg.MaxStreams)
	for {
		st, e := m.AcceptStream()
		if e != nil {
			return
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem; st.Close() }()
				if e := handleStream(st, proxy, cfg); e != nil {
					log.Debug("stream ended", "error", e)
				}
			}()
		default:
			st.Close()
		}
	}
}
func handleStream(st net.Conn, proxy string, cfg Config) error {
	var h [4]byte
	if _, e := io.ReadFull(st, h[:]); e != nil {
		return e
	}
	if h[0] != 1 {
		return errors.New("unsupported stream version")
	}
	switch h[1] {
	case cmdConnect:
		t, e := readTarget(st)
		if e != nil {
			return e
		}
		if cfg.DenyPrivate {
			if _, e := resolveAllowed(t.Host); e != nil {
				st.Write([]byte{1})
				return e
			}
		}
		out, e := socksDial(proxy, t)
		if e != nil {
			st.Write([]byte{1})
			return e
		}
		defer out.Close()
		if _, e = st.Write([]byte{0}); e != nil {
			return e
		}
		return bridge(st, out)
	case cmdUDP:
		return udpExit(st, cfg, nil)
	default:
		return errors.New("unknown stream command")
	}
}
func bridge(a, b net.Conn) error {
	done := make(chan error, 2)
	copyHalf := func(dst, src net.Conn) {
		_, e := io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- e
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	e1 := <-done
	e2 := <-done
	if e1 != nil {
		return e1
	}
	return e2
}
func parseSocksDatagram(b []byte) (target, int, error) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return target{}, 0, errors.New("bad SOCKS UDP header")
	}
	r := &sliceReader{b: b[3:]}
	t, e := readTarget(r)
	if e != nil {
		return t, 0, e
	}
	return t, 3 + r.i, nil
}

type sliceReader struct {
	b []byte
	i int
}

func (r *sliceReader) Read(p []byte) (int, error) {
	if r.i >= len(r.b) {
		return 0, io.EOF
	}
	n := copy(p, r.b[r.i:])
	r.i += n
	return n, nil
}
func appendSocksAddr(b []byte, t target) []byte {
	ip := net.ParseIP(t.Host)
	if ip == nil {
		b = append(b, 3, byte(len(t.Host)))
		b = append(b, t.Host...)
	} else if v := ip.To4(); v != nil {
		b = append(b, 1)
		b = append(b, v...)
	} else {
		b = append(b, 4)
		b = append(b, ip.To16()...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], t.Port)
	return append(b, p[:]...)
}
func isDeniedTarget(host string) bool {
	ips, e := net.LookupIP(host)
	if e != nil {
		return true
	}
	for _, ip := range ips {
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			return true
		}
		if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return len(ips) == 0
}

func resolveAllowed(host string) ([]net.IP, error) {
	ip := net.ParseIP(host)
	if ip != nil {
		if deniedIP(ip) {
			return nil, errors.New("destination denied")
		}
		return []net.IP{ip}, nil
	}
	ips, e := net.LookupIP(host)
	if e != nil {
		return nil, e
	}
	if len(ips) == 0 {
		return nil, errors.New("no addresses")
	}
	for _, v := range ips {
		if deniedIP(v) {
			return nil, errors.New("destination denied")
		}
	}
	return ips, nil
}
func deniedIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	v := ip.To4()
	return v != nil && v[0] == 100 && v[1] >= 64 && v[1] <= 127
}
