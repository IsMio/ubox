package tunnel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/hashicorp/yamux"
)

func handleSOCKS(c net.Conn, session *tunnelSession, cfg Config, hub *nativeHub) {
	var h [2]byte
	if _, e := io.ReadFull(c, h[:]); e != nil || h[0] != 5 {
		return
	}
	methods := make([]byte, int(h[1]))
	if _, e := io.ReadFull(c, methods); e != nil {
		return
	}
	ok := byte(255)
	for _, v := range methods {
		if v == 0 {
			ok = 0
		}
	}
	c.Write([]byte{5, ok})
	if ok != 0 {
		return
	}
	var req [3]byte
	if _, e := io.ReadFull(c, req[:]); e != nil || req[0] != 5 {
		return
	}
	var atyp [1]byte
	if _, e := io.ReadFull(c, atyp[:]); e != nil {
		return
	}
	t, e := readTargetATYP(c, atyp[0])
	if e != nil {
		return
	}
	if req[1] == 1 {
		tcpSOCKS(c, session.mux, t, cfg)
		return
	}
	if req[1] == 3 {
		udpSOCKS(c, session, cfg, hub)
		return
	}
	c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
}
func tcpSOCKS(c net.Conn, m *yamux.Session, t target, cfg Config) {
	st, e := m.Open()
	if e != nil {
		return
	}
	defer st.Close()
	st.SetDeadline(time.Now().Add(time.Duration(cfg.ConnectTimeout)))
	if _, e = st.Write([]byte{1, cmdConnect, 0, 0}); e != nil {
		return
	}
	if e = writeTarget(st, t); e != nil {
		return
	}
	var status [1]byte
	if _, e = io.ReadFull(st, status[:]); e != nil {
		return
	}
	if status[0] != 0 {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	_ = st.SetDeadline(time.Time{})
	_ = bridge(c, st)
}
func udpSOCKS(c net.Conn, session *tunnelSession, cfg Config, hub *nativeHub) {
	u, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer u.Close()

	if cfg.UDPTransport == "auto" && session.nativeUDPAvailable() {
		st, err := session.mux.Open()
		if err == nil {
			native, nativeErr := tryNativeEntryAssociation(st, u, session, hub, cfg, func() error {
				return writeUDPAssociateReply(c, u)
			})
			if native {
				return
			}
			_ = st.Close()
			session.disableNativeUDP()
			if nativeErr != nil {
				processUDPStats.recordDrop("native_fallback")
			}
		}
	}

	st, e := session.mux.Open()
	if e != nil {
		return
	}
	defer st.Close()
	_ = st.SetWriteDeadline(time.Now().Add(time.Duration(cfg.ConnectTimeout)))
	if _, e = st.Write([]byte{1, cmdUDP, 0, 0}); e != nil {
		return
	}
	_ = st.SetWriteDeadline(time.Time{})
	if e = writeUDPAssociateReply(c, u); e != nil {
		return
	}

	if e := runEntryUDPAssociation(c, u, st, time.Duration(cfg.IdleTimeout), cfg); e != nil {
		return
	}
}

func writeUDPAssociateReply(c net.Conn, u *net.UDPConn) error {
	a := u.LocalAddr().(*net.UDPAddr)
	_, err := c.Write([]byte{
		5, 0, 0, 1, 127, 0, 0, 1,
		byte(a.Port >> 8), byte(a.Port),
	})
	return err
}

func handleExitStream(
	st net.Conn,
	cfg Config,
	sb *singBoxRuntime,
	codec *nativeDatagramCodec,
	log *slog.Logger,
) error {
	var h [4]byte
	if _, e := io.ReadFull(st, h[:]); e != nil {
		return e
	}
	if h[0] != 1 && h[0] != 2 {
		return errors.New("bad stream version")
	}
	if h[1] == cmdUDP {
		if h[0] == 2 && cfg.UDPTransport == "auto" {
			return udpExitNative(st, cfg, sb, codec, log)
		}
		if h[0] == 2 {
			_, _ = st.Write([]byte{1})
			return errors.New("native UDP transport is disabled")
		}
		return udpExit(st, cfg, sb)
	}
	if h[1] != cmdConnect {
		return errors.New("unsupported exit stream command")
	}
	t, e := readTarget(st)
	if e != nil {
		return e
	}
	if cfg.DenyPrivate {
		ips, e := resolveAllowed(t.Host)
		if e != nil {
			st.Write([]byte{1})
			return e
		}
		t.Host = ips[0].String()
	}
	out, e := dialExitTarget(cfg, sb, t)
	if e != nil {
		st.Write([]byte{1})
		return e
	}
	defer out.Close()
	if _, e = st.Write([]byte{0}); e != nil {
		return e
	}
	return bridge(st, out)
}

func dialExitTarget(cfg Config, sb *singBoxRuntime, t target) (net.Conn, error) {
	if sb != nil {
		return sb.dialTCP(context.Background(), t)
	}
	if cfg.DialSOCKS5 != "" {
		return socksDialTimeout(cfg.DialSOCKS5, t, time.Duration(cfg.ConnectTimeout))
	}
	return net.DialTimeout(
		"tcp",
		net.JoinHostPort(t.Host, strconv.Itoa(int(t.Port))),
		time.Duration(cfg.ConnectTimeout),
	)
}
