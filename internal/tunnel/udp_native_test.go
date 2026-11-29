package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
)

func testNativeCodecs(t *testing.T) (*nativeDatagramCodec, *nativeDatagramCodec) {
	t.Helper()
	secret := bytes.Repeat([]byte{0x42}, 32)
	entry, err := newNativeDatagramCodecFromSecret(secret, true)
	if err != nil {
		t.Fatal(err)
	}
	exit, err := newNativeDatagramCodecFromSecret(secret, false)
	if err != nil {
		t.Fatal(err)
	}
	return entry, exit
}

func TestNativeDatagramCryptoUsesDirectionalKeys(t *testing.T) {
	entry, exit := testNativeCodecs(t)
	packet, err := entry.seal(nativePacket{
		assoc:       7,
		frameType:   nativeData,
		messageID:   1,
		fragCount:   1,
		originalLen: 5,
		payload:     []byte("hello"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.open(packet); err == nil {
		t.Fatal("entry unexpectedly decrypted its own outbound traffic")
	}
	got, err := exit.open(packet)
	if err != nil {
		t.Fatal(err)
	}
	if got.assoc != 7 || string(got.payload) != "hello" {
		t.Fatalf("unexpected packet: %+v", got)
	}
	if _, err := exit.open(packet); err == nil {
		t.Fatal("replayed packet was accepted")
	}

	reply, err := exit.seal(nativePacket{
		assoc:       7,
		frameType:   nativeData,
		messageID:   1,
		fragCount:   1,
		originalLen: 5,
		payload:     []byte("world"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err = entry.open(reply)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.payload) != "world" {
		t.Fatalf("unexpected reply %q", got.payload)
	}
}

func TestNativeDatagramFragmentationAndReassembly(t *testing.T) {
	entry, exit := testNativeCodecs(t)
	payload := bytes.Repeat([]byte("0123456789abcdef"), (maxUDPFrame+15)/16)
	payload = payload[:maxUDPFrame]
	packets, err := sealNativeDatagram(entry, 9, nativeData, 3, 1200, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) < 2 {
		t.Fatalf("expected fragmented payload, got %d packet", len(packets))
	}
	for _, raw := range packets {
		if len(raw) > 1200 {
			t.Fatalf("packet exceeds configured MTU: %d", len(raw))
		}
	}
	reassembler := newNativeReassembler(time.Second, 1200)
	for index := len(packets) - 1; index >= 0; index-- {
		p, err := exit.open(packets[index])
		if err != nil {
			t.Fatal(err)
		}
		got, err := reassembler.add(p, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 && !bytes.Equal(got, payload) {
			t.Fatalf("reassembled payload mismatch: got %d want %d", len(got), len(payload))
		}
	}
}

func TestNativeDatagramDropsIncompleteAndDuplicateFragments(t *testing.T) {
	entry, exit := testNativeCodecs(t)
	payload := bytes.Repeat([]byte{'x'}, 3000)
	packets, err := sealNativeDatagram(entry, 10, nativeData, 1, 576, payload)
	if err != nil {
		t.Fatal(err)
	}
	reassembler := newNativeReassembler(10*time.Millisecond, 576)
	first, err := exit.open(packets[0])
	if err != nil {
		t.Fatal(err)
	}
	started := time.Unix(100, 0)
	if got, err := reassembler.add(first, started); err != nil || got != nil {
		t.Fatalf("partial fragment: payload=%v err=%v", got, err)
	}
	second, err := exit.open(packets[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reassembler.add(second, started); err != nil {
		t.Fatal(err)
	}
	if expired := reassembler.expire(started.Add(20 * time.Millisecond)); expired != 1 {
		t.Fatalf("expired assemblies=%d want 1", expired)
	}
}

func TestNativeDatagramStaleTimestamp(t *testing.T) {
	now := time.Unix(1000, 0)
	if !nativeDatagramStale(nativePacket{sent: now.Add(-time.Second)}, now, 500*time.Millisecond) {
		t.Fatal("stale packet was accepted")
	}
	if nativeDatagramStale(nativePacket{sent: now}, now, 500*time.Millisecond) {
		t.Fatal("fresh packet was rejected")
	}
	if !nativeDatagramStale(nativePacket{sent: now.Add(10 * time.Second)}, now, 500*time.Millisecond) {
		t.Fatal("packet with invalid future timestamp was accepted")
	}
}

func TestControlFrameRoundTrip(t *testing.T) {
	var b bytes.Buffer
	payload := []byte("target")
	if err := writeControlFrame(&b, payload); err != nil {
		t.Fatal(err)
	}
	got, err := readControlFrame(&b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q want %q", got, payload)
	}
}

func TestSessionPoolRoundRobinAndPrune(t *testing.T) {
	first, closeFirst := testYamuxSession(t)
	second, closeSecond := testYamuxSession(t)
	defer closeSecond()
	pool := newSessionPool(2)
	if pool.add(first, nil) == nil || pool.add(second, nil) == nil {
		t.Fatal("failed to add sessions")
	}
	a := pool.nextSession()
	b := pool.nextSession()
	c := pool.nextSession()
	if a.mux == b.mux || a.mux != c.mux {
		t.Fatal("new associations were not distributed round-robin")
	}
	closeFirst()
	live := pool.nextSession()
	if live.mux != second {
		t.Fatal("closed session remained in the pool")
	}
}

func TestSessionNativeUDPStatusDoesNotBlockFallback(t *testing.T) {
	entryCodec, _ := testNativeCodecs(t)
	session := &tunnelSession{codec: entryCodec, cid: entryCodec.cid}
	if !session.beginNativeUDPProbe() {
		t.Fatal("initial native UDP probe did not start")
	}
	if session.nativeUDPAvailable() {
		t.Fatal("an in-flight probe was treated as available")
	}
	if session.beginNativeUDPProbe() {
		t.Fatal("duplicate native UDP probe started")
	}
	session.disableNativeUDP()
	if session.beginNativeUDPProbe() {
		t.Fatal("failed native UDP path was probed again")
	}
}

func testYamuxSession(t *testing.T) (*yamux.Session, func()) {
	t.Helper()
	a, b := net.Pipe()
	server, err := yamux.Server(a, yamux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	client, err := yamux.Client(b, yamux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	return server, func() {
		_ = client.Close()
		_ = server.Close()
	}
}

func TestMetricsTextContainsNativeCarrierStatistics(t *testing.T) {
	text := processUDPStats.prometheusText()
	for _, metric := range []string{
		"return_tunnel_udp_associations_active",
		"return_tunnel_native_udp_packets_total",
		"return_tunnel_udp_queue_dwell_seconds_bucket",
	} {
		if !strings.Contains(text, metric) {
			t.Fatalf("metrics output missing %s", metric)
		}
	}
}

func TestSealNativeDatagramRejectsOversizeAndTinyMTU(t *testing.T) {
	entry, _ := testNativeCodecs(t)
	if _, err := sealNativeDatagram(entry, 1, nativeData, 1, 32, []byte("x")); err == nil {
		t.Fatal("expected too-small MTU rejection")
	}
	if _, err := sealNativeDatagram(entry, 1, nativeData, 1, 1200, make([]byte, 65536)); err == nil {
		t.Fatal("expected oversized payload rejection")
	}
}

func TestNativePacketHeaderPeek(t *testing.T) {
	entry, _ := testNativeCodecs(t)
	raw, err := entry.seal(nativePacket{
		assoc:       1,
		frameType:   nativeHello,
		messageID:   1,
		fragCount:   1,
		originalLen: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	cid, err := peekNativeCID(raw)
	if err != nil {
		t.Fatal(err)
	}
	if cid != entry.cid || binary.BigEndian.Uint32(raw[12:16]) != 1 {
		t.Fatal("unexpected native packet header")
	}
	if _, err := peekNativeCID([]byte("bad")); err == nil {
		t.Fatal("invalid header was accepted")
	}
}

func TestNativeUDPEndToEndThroughYamux(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, maxUDPFrame)
		for {
			n, source, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := echo.WriteToUDP(buf[:n], source); err != nil {
				return
			}
		}
	}()

	cfg := testUDPConfig()
	cfg.IdleTimeout = Duration(10 * time.Second)
	cfg.UDPTransport = "auto"
	cfg.UDPDatagramMaxAge = Duration(time.Second)
	cfg.UDPDatagramMTU = 1200

	hub, err := startNativeHub("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	cfg.Server = hub.conn.LocalAddr().String()

	entryCodec, exitCodec := testNativeCodecs(t)
	hub.addSession(entryCodec)

	entryRaw, exitRaw := net.Pipe()
	entryMux, err := yamux.Server(entryRaw, yamux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	exitMux, err := yamux.Client(exitRaw, yamux.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer entryMux.Close()
	defer exitMux.Close()
	go func() {
		for {
			stream, err := exitMux.AcceptStream()
			if err != nil {
				return
			}
			go func() {
				defer stream.Close()
				_ = handleExitStream(stream, cfg, nil, exitCodec, slog.Default())
			}()
		}
	}()

	entryClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	clientPeer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer clientPeer.Close()

	stream, err := entryMux.Open()
	if err != nil {
		t.Fatal(err)
	}
	session := &tunnelSession{mux: entryMux, codec: entryCodec, cid: entryCodec.cid}
	nativeResult := make(chan error, 1)
	associationReady := make(chan struct{})
	go func() {
		used, err := tryNativeEntryAssociation(stream, entryClient, session, hub, cfg, func() error {
			close(associationReady)
			return nil
		})
		if err == nil && !used {
			err = errors.New("native UDP negotiation did not select the UDP carrier")
		}
		nativeResult <- err
	}()

	deadline := time.Now().Add(3 * time.Second)
	select {
	case <-associationReady:
	case <-time.After(time.Until(deadline)):
		t.Fatal("native UDP association did not become ready")
	}

	echoTarget := echo.LocalAddr().(*net.UDPAddr)
	payload := make([]byte, 64)
	binary.BigEndian.PutUint64(payload[:8], 1)
	binary.BigEndian.PutUint64(payload[8:16], uint64(time.Now().UnixNano()))
	copy(payload[16:], "native-e2e")
	request := nativeSOCKSFrame(
		target{Host: echoTarget.IP.String(), Port: uint16(echoTarget.Port)},
		payload,
	)

	var body []byte
	for time.Now().Before(deadline) {
		if _, err := clientPeer.WriteToUDP(request, entryClient.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		_ = clientPeer.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		buf := make([]byte, maxUDPFrame)
		n, _, err := clientPeer.ReadFromUDP(buf)
		if err == nil {
			_, offset, err := parseSocksDatagram(buf[:n])
			if err != nil {
				t.Fatal(err)
			}
			body = append([]byte(nil), buf[offset:n]...)
			break
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				t.Fatal(err)
			}
		}
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("native UDP end-to-end payload mismatch: got %d bytes, want %d", len(body), len(payload))
	}

	_ = entryClient.Close()
	select {
	case err := <-nativeResult:
		if err == nil || errors.Is(err, io.EOF) {
			return
		}
		var ne net.Error
		if errors.As(err, &ne) {
			return
		}
	case <-time.After(3 * time.Second):
		t.Fatal("native UDP association did not stop")
	}
}

func TestNativeCarrierRoutesThroughServerDialSOCKS5(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, source, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if _, err := echo.WriteToUDP(buf[:n], source); err != nil {
				return
			}
		}
	}()

	proxy, closeProxy := startTestSOCKSUDPRelay(t)
	defer closeProxy()

	cfg := testUDPConfig()
	cfg.Server = echo.LocalAddr().String()
	cfg.ServerDialSOCKS5 = proxy
	cfg.ConnectTimeout = Duration(time.Second)
	carrier, err := newNativeCarrierTransport(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer carrier.Close()

	server, err := udpAddressTarget(cfg.Server)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("native-carrier-through-socks")
	if err := carrier.Send(server, payload); err != nil {
		t.Fatal(err)
	}
	if err := carrier.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	source, n, err := carrier.Receive(buf)
	if err != nil {
		t.Fatal(err)
	}
	if source != server {
		t.Fatalf("reply source %+v, want %+v", source, server)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("reply %q, want %q", buf[:n], payload)
	}
}

func startTestSOCKSUDPRelay(t *testing.T) (string, func()) {
	t.Helper()
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = relay.Close()
		t.Fatal(err)
	}
	closeProxy := sync.OnceFunc(func() {
		_ = control.Close()
		_ = relay.Close()
	})
	go func() {
		for {
			conn, err := control.Accept()
			if err != nil {
				return
			}
			go serveTestSOCKSUDPControl(conn, relay)
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, client, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			dst, offset, err := parseSocksDatagram(buf[:n])
			if err != nil {
				continue
			}
			upstream, err := net.DialUDP(
				"udp4",
				nil,
				&net.UDPAddr{IP: net.ParseIP(dst.Host), Port: int(dst.Port)},
			)
			if err != nil {
				continue
			}
			_ = upstream.SetDeadline(time.Now().Add(time.Second))
			if _, err := upstream.Write(buf[offset:n]); err == nil {
				reply := make([]byte, 65535)
				if count, err := upstream.Read(reply); err == nil {
					frame := append([]byte{0, 0, 0}, appendSocksAddr(nil, dst)...)
					frame = append(frame, reply[:count]...)
					_, _ = relay.WriteToUDP(frame, client)
				}
			}
			_ = upstream.Close()
		}
	}()
	return control.Addr().String(), closeProxy
}

func serveTestSOCKSUDPControl(conn net.Conn, relay *net.UDPConn) {
	defer conn.Close()
	var greeting [3]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting != [3]byte{5, 1, 0} {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	var request [10]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil || request[1] != 3 {
		return
	}
	address := relay.LocalAddr().(*net.UDPAddr)
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(reply[8:10], uint16(address.Port))
	if _, err := conn.Write(reply); err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, conn)
}
