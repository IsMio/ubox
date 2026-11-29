package tunnel

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestUDPFramesPreservePacketBoundaries(t *testing.T) {
	var stream bytes.Buffer
	payloads := [][]byte{[]byte("first"), []byte("second"), []byte{0, 1, 2, 3}}
	for _, payload := range payloads {
		if err := writeUDPFrame(&stream, payload); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range payloads {
		got, err := readUDPFrame(&stream)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("unexpected frame: got %v want %v", got, want)
		}
	}
}

func TestDirectUDPTransportReusesSourcePort(t *testing.T) {
	first, firstPeer := udpEchoServer(t)
	defer first.Close()
	second, secondPeer := udpEchoServer(t)
	defer second.Close()

	transport, err := newExitUDPTransport(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()

	for _, server := range []*net.UDPConn{first, second} {
		dst := target{
			Host: server.LocalAddr().(*net.UDPAddr).IP.String(),
			Port: uint16(server.LocalAddr().(*net.UDPAddr).Port),
		}
		if err := transport.Send(dst, []byte("probe")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		if _, n, err := transport.Receive(buf); err != nil || n != 5 {
			t.Fatalf("receive failed: n=%d err=%v", n, err)
		}
	}

	firstSourcePort := (<-firstPeer).Port
	secondSourcePort := (<-secondPeer).Port
	if firstSourcePort != secondSourcePort {
		t.Fatalf("source port changed between destinations: %d != %d", firstSourcePort, secondSourcePort)
	}
}

func TestUDPExitAssociationRoundTrip(t *testing.T) {
	echo, _ := udpEchoServer(t)
	defer echo.Close()
	client, server := net.Pipe()
	defer client.Close()

	go func() {
		_ = udpExit(server, Config{IdleTimeout: Duration(time.Second)}, nil)
	}()

	destination := echo.LocalAddr().(*net.UDPAddr)
	packet := append([]byte{0, 0, 0}, appendSocksAddr(nil, target{
		Host: destination.IP.String(),
		Port: uint16(destination.Port),
	})...)
	packet = append(packet, []byte("association")...)
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if err := writeUDPFrame(client, packet); err != nil {
		t.Fatal(err)
	}
	reply, err := readUDPFrame(client)
	if err != nil {
		t.Fatal(err)
	}
	if _, offset, err := parseSocksDatagram(reply); err != nil || string(reply[offset:]) != "association" {
		t.Fatalf("unexpected reply: header error=%v payload=%q", err, reply[offset:])
	}
}

func TestUDPEntryAssociationWrapsReturnDatagram(t *testing.T) {
	entryUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer entryUDP.Close()
	entryStream, exitStream := net.Pipe()
	defer exitStream.Close()
	control, controlPeer := net.Pipe()
	defer controlPeer.Close()

	done := make(chan error, 1)
	go func() {
		done <- runEntryUDPAssociation(
			control,
			entryUDP,
			entryStream,
			time.Second,
			Config{},
		)
	}()

	payload := []byte("association-reply")
	fakeExitDone := make(chan error, 1)
	go func() {
		request, err := readUDPFrame(exitStream)
		if err != nil {
			fakeExitDone <- err
			return
		}
		source, offset, err := parseSocksDatagram(request)
		if err != nil {
			fakeExitDone <- err
			return
		}
		if !bytes.Equal(request[offset:], payload) {
			fakeExitDone <- io.ErrUnexpectedEOF
			return
		}
		reply := append([]byte{0, 0, 0}, appendSocksAddr(nil, source)...)
		reply = append(reply, payload...)
		fakeExitDone <- writeUDPFrame(exitStream, reply)
	}()

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	request := append([]byte{0, 0, 0}, appendSocksAddr(nil, target{
		Host: "127.0.0.1",
		Port: 9999,
	})...)
	request = append(request, payload...)
	if _, err := client.WriteToUDP(request, entryUDP.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	response := make([]byte, 256)
	n, _, err := client.ReadFromUDP(response)
	if err != nil {
		t.Fatal(err)
	}
	source, offset, err := parseSocksDatagram(response[:n])
	if err != nil {
		t.Fatal(err)
	}
	if source.Host != "127.0.0.1" || source.Port != 9999 {
		t.Fatalf("unexpected source: %s:%d", source.Host, source.Port)
	}
	if !bytes.Equal(response[offset:n], payload) {
		t.Fatalf("unexpected reply payload: %q", response[offset:n])
	}
	if err := <-fakeExitDone; err != nil {
		t.Fatal(err)
	}
	_ = controlPeer.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("entry association did not stop")
	}
}

func udpEchoServer(t *testing.T) (*net.UDPConn, <-chan *net.UDPAddr) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	peers := make(chan *net.UDPAddr, 4)
	go func() {
		buf := make([]byte, 1024)
		for {
			n, source, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			peers <- source
			_, _ = conn.WriteToUDP(buf[:n], source)
		}
	}()
	return conn, peers
}

func TestUDPFrameRejectsEmptyPayload(t *testing.T) {
	err := writeUDPFrame(io.Discard, nil)
	if err == nil {
		t.Fatal("expected empty payload to be rejected")
	}
}
