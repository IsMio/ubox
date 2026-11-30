package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
)

const (
	cmdConnect      byte = 1
	cmdUDP          byte = 2
	socksCmdConnect byte = 1
	socksCmdUDP     byte = 3
)

func bridge(left, right net.Conn) error {
	done := make(chan error, 2)
	copyHalf := func(destination, source net.Conn) {
		_, err := io.Copy(destination, source)
		if closeWriter, ok := destination.(interface{ CloseWrite() error }); ok {
			_ = closeWriter.CloseWrite()
		} else {
			_ = destination.Close()
		}
		done <- err
	}
	go copyHalf(left, right)
	go copyHalf(right, left)
	firstErr := <-done
	secondErr := <-done
	if firstErr != nil {
		return firstErr
	}
	return secondErr
}

func parseSocksDatagram(payload []byte) (target, int, error) {
	if len(payload) < 4 || payload[0] != 0 || payload[1] != 0 || payload[2] != 0 {
		return target{}, 0, errors.New("bad SOCKS UDP header")
	}
	reader := &sliceReader{payload: payload[3:]}
	destination, err := readTarget(reader)
	if err != nil {
		return destination, 0, err
	}
	return destination, 3 + reader.offset, nil
}

type sliceReader struct {
	payload []byte
	offset  int
}

func (r *sliceReader) Read(payload []byte) (int, error) {
	if r.offset >= len(r.payload) {
		return 0, io.EOF
	}
	n := copy(payload, r.payload[r.offset:])
	r.offset += n
	return n, nil
}

func appendSocksAddr(payload []byte, destination target) []byte {
	ip := net.ParseIP(destination.Host)
	if ip == nil {
		payload = append(payload, 3, byte(len(destination.Host)))
		payload = append(payload, destination.Host...)
	} else if ipv4 := ip.To4(); ipv4 != nil {
		payload = append(payload, 1)
		payload = append(payload, ipv4...)
	} else {
		payload = append(payload, 4)
		payload = append(payload, ip.To16()...)
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], destination.Port)
	return append(payload, port[:]...)
}

func isDeniedTarget(host string) bool {
	ips, err := net.LookupIP(host)
	if err != nil {
		return true
	}
	for _, ip := range ips {
		if deniedIP(ip) {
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
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("no addresses")
	}
	for _, address := range ips {
		if deniedIP(address) {
			return nil, errors.New("destination denied")
		}
	}
	return ips, nil
}

func deniedIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() ||
		ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	ipv4 := ip.To4()
	return ipv4 != nil &&
		ipv4[0] == 100 &&
		ipv4[1] >= 64 &&
		ipv4[1] <= 127
}
