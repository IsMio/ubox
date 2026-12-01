package tunnel

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

func handleSOCKS(client net.Conn, session *tunnelSession, cfg Config, hub *nativeHub) {
	var header [2]byte
	if _, err := io.ReadFull(client, header[:]); err != nil || header[0] != 5 {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	accepted := byte(255)
	for _, method := range methods {
		if method == 0 {
			accepted = 0
		}
	}
	if _, err := client.Write([]byte{5, accepted}); err != nil || accepted != 0 {
		return
	}
	var request [3]byte
	if _, err := io.ReadFull(client, request[:]); err != nil || request[0] != 5 || request[2] != 0 {
		return
	}
	var addressType [1]byte
	if _, err := io.ReadFull(client, addressType[:]); err != nil {
		return
	}
	destination, err := readTargetATYP(client, addressType[0])
	if err != nil {
		return
	}
	switch request[1] {
	case socksCmdConnect:
		tcpSOCKS(client, session.mux, destination, cfg)
	case socksCmdUDP:
		udpSOCKS(client, session, cfg, hub)
	default:
		_, _ = client.Write(socksErrorReply(7))
	}
}

func tcpSOCKS(client net.Conn, muxSession *yamux.Session, destination target, cfg Config) {
	stream, err := muxSession.Open()
	if err != nil {
		_, _ = client.Write(socksErrorReply(1))
		return
	}
	defer stream.Close()
	timeout := time.Duration(cfg.ConnectTimeout)
	_ = stream.SetDeadline(time.Now().Add(timeout))
	if _, err = stream.Write([]byte{1, cmdConnect, 0, 0}); err != nil {
		return
	}
	if err = writeTarget(stream, destination); err != nil {
		return
	}
	var status [1]byte
	if _, err = io.ReadFull(stream, status[:]); err != nil {
		return
	}
	if status[0] != 0 {
		_, _ = client.Write(socksErrorReply(5))
		return
	}
	_, _ = client.Write(socksSuccessReply(nil))
	_ = stream.SetDeadline(time.Time{})
	_ = bridge(client, stream)
}

func udpSOCKS(client net.Conn, session *tunnelSession, cfg Config, hub *nativeHub) {
	udpClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_, _ = client.Write(socksErrorReply(1))
		return
	}
	defer udpClient.Close()

	if cfg.UDPTransport == "auto" && session.nativeUDPAvailable() {
		stream, err := session.mux.Open()
		if err == nil {
			native, nativeErr := tryNativeEntryAssociation(
				stream,
				udpClient,
				session,
				hub,
				cfg,
				func() error {
					return writeUDPAssociateReply(client, udpClient)
				},
			)
			if native {
				return
			}
			_ = stream.Close()
			session.disableNativeUDP()
			if nativeErr != nil {
				processUDPStats.recordDrop("native_fallback")
			}
		}
	}

	stream, err := session.mux.Open()
	if err != nil {
		_, _ = client.Write(socksErrorReply(1))
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(time.Duration(cfg.ConnectTimeout)))
	if _, err = stream.Write([]byte{1, cmdUDP, 0, 0}); err != nil {
		return
	}
	_ = stream.SetDeadline(time.Time{})
	if err = writeUDPAssociateReply(client, udpClient); err != nil {
		return
	}
	_ = runEntryUDPAssociation(
		client,
		udpClient,
		stream,
		time.Duration(cfg.IdleTimeout),
		cfg,
	)
}

func writeUDPAssociateReply(client net.Conn, udpSocket *net.UDPConn) error {
	address := udpSocket.LocalAddr().(*net.UDPAddr)
	_, err := client.Write(socksSuccessReply(address))
	return err
}

func socksSuccessReply(address *net.UDPAddr) []byte {
	if address == nil {
		return []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	}
	ip := address.IP.To4()
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1).To4()
	}
	return []byte{
		5, 0, 0, 1, ip[0], ip[1], ip[2], ip[3],
		byte(address.Port >> 8), byte(address.Port),
	}
}

func socksErrorReply(code byte) []byte {
	return []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}
}

func handleExitStream(
	stream net.Conn,
	cfg Config,
	singBox *singBoxRuntime,
	codec *nativeDatagramCodec,
	log *slog.Logger,
) error {
	var header [4]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return err
	}
	if (header[0] != 1 && header[0] != 2) || header[2] != 0 || header[3] != 0 {
		return errors.New("bad stream header")
	}
	switch header[1] {
	case cmdConnect:
		destination, err := readTarget(stream)
		if err != nil {
			return err
		}
		return handleExitTCP(stream, destination, cfg, singBox)
	case cmdUDP:
		if header[0] == 2 && cfg.UDPTransport == "auto" {
			return udpExitNative(stream, cfg, singBox, codec, log)
		}
		if header[0] == 2 {
			_, _ = stream.Write([]byte{1})
			return errors.New("native UDP transport is disabled")
		}
		return udpExit(stream, cfg, singBox)
	default:
		return errors.New("unsupported exit stream command")
	}
}

func handleExitTCP(
	stream net.Conn,
	destination target,
	cfg Config,
	singBox *singBoxRuntime,
) error {
	var destinationAddresses []netip.Addr
	if cfg.DenyPrivate {
		addresses, err := resolveAllowed(destination.Host)
		if err != nil {
			_, _ = stream.Write([]byte{1})
			return err
		}
		destinationAddresses = make([]netip.Addr, 0, len(addresses))
		for _, address := range addresses {
			parsed, ok := netip.AddrFromSlice(address)
			if !ok {
				continue
			}
			destinationAddresses = append(destinationAddresses, parsed.Unmap())
		}
	}

	result := newRouteResult()
	routed := &tcpRoutingConn{Conn: stream, result: result}
	done := make(chan struct{})
	var doneOnce sync.Once
	onClose := func(error) {
		doneOnce.Do(func() { close(done) })
	}
	if err := singBox.routeTCP(
		context.Background(),
		routed,
		destination,
		destinationAddresses,
		onClose,
	); err != nil {
		_, _ = stream.Write([]byte{1})
		return err
	}
	if err := result.wait(time.Duration(cfg.ConnectTimeout)); err != nil {
		_, _ = stream.Write([]byte{1})
		return err
	}
	if _, err := stream.Write([]byte{0}); err != nil {
		return err
	}
	<-done
	return nil
}

type routeResult struct {
	once   sync.Once
	result chan error
}

func newRouteResult() *routeResult {
	return &routeResult{result: make(chan error, 1)}
}

func (r *routeResult) success() {
	r.once.Do(func() { r.result <- nil })
}

func (r *routeResult) failure(err error) {
	r.once.Do(func() {
		if err == nil {
			err = errors.New("route handshake failed")
		}
		r.result <- err
	})
}

func (r *routeResult) wait(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-r.result:
		return err
	case <-timer.C:
		return errors.New("route handshake timed out")
	}
}

type tcpRoutingConn struct {
	net.Conn
	result *routeResult
}

func (c *tcpRoutingConn) ConnHandshakeSuccess(net.Conn) error {
	c.result.success()
	return nil
}

func (c *tcpRoutingConn) HandshakeFailure(err error) error {
	c.result.failure(err)
	return nil
}
