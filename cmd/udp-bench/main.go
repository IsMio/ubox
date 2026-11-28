package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"
)

const (
	probeHeaderLen = 16
	socksIPv4      = byte(1)
)

type result struct {
	Stream        int       `json:"stream"`
	Sort          []float64 `json:"-"`
	Sent          int       `json:"sent"`
	Received      int       `json:"received"`
	Lost          int       `json:"lost"`
	Duplicates    int       `json:"duplicates"`
	OutOfOrder    int       `json:"out_of_order"`
	Stale500MS    int       `json:"stale_over_500ms"`
	MinMS         float64   `json:"latency_min_ms"`
	P50MS         float64   `json:"latency_p50_ms"`
	P95MS         float64   `json:"latency_p95_ms"`
	P99MS         float64   `json:"latency_p99_ms"`
	MaxMS         float64   `json:"latency_max_ms"`
	JitterMS      float64   `json:"jitter_avg_ms"`
	JitterSamples int       `json:"jitter_samples"`
	MaxLossBurst  int       `json:"max_loss_burst"`
	RecoveryMS    float64   `json:"max_loss_recovery_ms"`
}

type socksAssociation struct {
	control net.Conn
	relay   *net.UDPAddr
}

type jitterAccumulator struct {
	previous float64
	have     bool
	total    float64
	samples  int
}

func (j *jitterAccumulator) observe(latency float64) {
	if j.have {
		j.total += math.Abs(latency - j.previous)
		j.samples++
	}
	j.previous = latency
	j.have = true
}

func (j jitterAccumulator) average() (float64, int) {
	if j.samples == 0 {
		return 0, 0
	}
	return j.total / float64(j.samples), j.samples
}

func main() {
	targetText := flag.String("target", "127.0.0.1:9999", "UDP echo target")
	proxy := flag.String("proxy", "", "SOCKS5 proxy host:port")
	seconds := flag.Float64("seconds", 5, "send duration in seconds")
	rate := flag.Float64("rate", 20, "packets per second per stream")
	streams := flag.Int("streams", 1, "independent UDP associations")
	size := flag.Int("size", 200, "UDP payload size including 16-byte probe header")
	timeout := flag.Duration("timeout", 5*time.Second, "per-packet response timeout")
	flag.Parse()
	if *seconds <= 0 || *rate <= 0 || *streams <= 0 || *size < probeHeaderLen || *size > 65535 {
		fmt.Fprintln(os.Stderr, "seconds, rate, streams, and size are outside valid ranges")
		os.Exit(2)
	}
	target, err := net.ResolveUDPAddr("udp4", *targetText)
	if err != nil {
		fatal(err)
	}

	results := make([]result, *streams)
	errs := make([]error, *streams)
	var wg sync.WaitGroup
	for index := range results {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			results[index], errs[index] = runStream(index, target, *proxy, *seconds, *rate, *size, *timeout)
		}(index)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			fatal(err)
		}
	}
	aggregate := aggregateResults(results, target.String(), *seconds, *rate, *size, *proxy != "")
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(aggregate); err != nil {
		fatal(err)
	}
}

func runStream(index int, target *net.UDPAddr, proxy string, seconds, rate float64, size int, timeout time.Duration) (result, error) {
	r := result{Stream: index}
	destination := target
	var control net.Conn
	var err error
	if proxy != "" {
		var association *socksAssociation
		association, err = openSOCKSUDP(proxy, timeout)
		if err != nil {
			return r, err
		}
		defer association.control.Close()
		control = association.control
		destination = association.relay
	}
	conn, err := net.DialUDP("udp4", nil, destination)
	if err != nil {
		return r, err
	}
	defer conn.Close()

	type pendingPacket struct {
		sent     time.Time
		target   *net.UDPAddr
		original []byte
		retries  int
	}
	pending := make(map[uint64]pendingPacket)
	received := make(map[uint64]bool)
	var latencies []float64
	var jitter jitterAccumulator
	highest := uint64(0)
	var seq uint64
	buf := make([]byte, 65535)
	interval := time.Duration(float64(time.Second) / rate)
	started := time.Now()
	nextSend := started
	sendUntil := started.Add(time.Duration(seconds * float64(time.Second)))
	receiveUntil := sendUntil
	nextSequence := func() uint64 {
		seq++
		return seq
	}
	packet := make([]byte, size)

	for time.Now().Before(sendUntil) || len(pending) > 0 {
		now := time.Now()
		if now.Before(sendUntil) && !now.Before(nextSend) {
			id := nextSequence()
			binary.BigEndian.PutUint64(packet[:8], id)
			binary.BigEndian.PutUint64(packet[8:16], uint64(now.UnixNano()))
			for i := probeHeaderLen; i < len(packet); i++ {
				packet[i] = byte(id)
			}
			wire := packet
			if proxy != "" {
				wire = encodeSOCKSDatagram(target, packet)
			}
			if _, err := conn.Write(wire); err != nil {
				return r, err
			}
			pending[id] = pendingPacket{
				sent:     now,
				target:   target,
				original: append([]byte(nil), packet...),
			}
			r.Sent++
			nextSend = nextSend.Add(interval)
			if delay := time.Since(nextSend); delay > interval {
				nextSend = now.Add(interval)
			}
		}

		wait := time.Millisecond
		if len(pending) == 0 {
			wait = minDuration(time.Until(nextSend), 10*time.Millisecond)
		}
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		n, readErr := conn.Read(buf)
		if readErr == nil {
			payload := buf[:n]
			if proxy != "" {
				payload, err = parseSOCKSDatagram(payload)
				if err != nil {
					continue
				}
			}
			if len(payload) < probeHeaderLen {
				continue
			}
			id := binary.BigEndian.Uint64(payload[:8])
			if received[id] {
				r.Duplicates++
				continue
			}
			item, ok := pending[id]
			if !ok {
				continue
			}
			received[id] = true
			delete(pending, id)
			r.Received++
			latency := time.Since(item.sent).Seconds() * 1000
			latencies = append(latencies, latency)
			if latency > 500 {
				r.Stale500MS++
			}
			jitter.observe(latency)
			if id < highest {
				r.OutOfOrder++
			} else {
				highest = id
			}
		} else if !errors.Is(readErr, os.ErrDeadlineExceeded) {
			if ne, ok := readErr.(net.Error); !ok || !ne.Timeout() {
				return r, readErr
			}
		}

		now = time.Now()
		for id, item := range pending {
			if now.Sub(item.sent) >= timeout {
				delete(pending, id)
			}
		}
		if len(pending) > 0 {
			receiveUntil = now.Add(timeout)
		}
		_ = receiveUntil
	}

	sort.Float64s(latencies)
	r.Lost = r.Sent - r.Received
	if len(latencies) > 0 {
		r.MinMS = round(latencies[0])
		r.P50MS = round(percentile(latencies, 0.50))
		r.P95MS = round(percentile(latencies, 0.95))
		r.P99MS = round(percentile(latencies, 0.99))
		r.MaxMS = round(latencies[len(latencies)-1])
	}
	jitterAverage, jitterSamples := jitter.average()
	r.JitterMS = round(jitterAverage)
	r.JitterSamples = jitterSamples
	lost := make([]uint64, 0)
	for id := uint64(1); id <= seq; id++ {
		if !received[id] {
			lost = append(lost, id)
		}
	}
	for index := 0; index < len(lost); {
		end := index + 1
		for end < len(lost) && lost[end] == lost[end-1]+1 {
			end++
		}
		r.MaxLossBurst = max(r.MaxLossBurst, end-index)
		if end < len(lost) {
			before := started.Add(time.Duration(float64(lost[index]-1) * float64(interval)))
			after := started.Add(time.Duration(float64(lost[end]-1) * float64(interval)))
			r.RecoveryMS = math.Max(r.RecoveryMS, round(after.Sub(before).Seconds()*1000))
		}
		index = end
	}
	r.Sort = latencies
	_ = control
	return r, nil
}

type aggregateResult struct {
	Transport     string      `json:"transport"`
	Target        string      `json:"target"`
	Streams       int         `json:"streams"`
	Seconds       float64     `json:"seconds"`
	Rate          float64     `json:"rate"`
	Size          int         `json:"size"`
	Sent          int         `json:"sent"`
	Received      int         `json:"received"`
	Lost          int         `json:"lost"`
	Duplicates    int         `json:"duplicates"`
	OutOfOrder    int         `json:"out_of_order"`
	Stale500MS    int         `json:"stale_over_500ms"`
	LatencyMS     percentiles `json:"latency_ms"`
	JitterMS      float64     `json:"jitter_avg_ms"`
	JitterSamples int         `json:"jitter_samples"`
	MaxLossBurst  int         `json:"max_loss_burst"`
	RecoveryMS    float64     `json:"max_loss_recovery_ms"`
	PerStream     []result    `json:"per_stream"`
}

type percentiles struct {
	Min float64 `json:"min"`
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
	Max float64 `json:"max"`
}

func aggregateResults(results []result, target string, seconds, rate float64, size int, proxied bool) aggregateResult {
	out := aggregateResult{
		Transport: "direct-udp",
		Target:    target,
		Streams:   len(results),
		Seconds:   seconds,
		Rate:      rate,
		Size:      size,
		PerStream: results,
	}
	if proxied {
		out.Transport = "socks5-udp"
	}
	var all []float64
	for _, item := range results {
		out.Sent += item.Sent
		out.Received += item.Received
		out.Lost += item.Lost
		out.Duplicates += item.Duplicates
		out.OutOfOrder += item.OutOfOrder
		out.Stale500MS += item.Stale500MS
		out.MaxLossBurst = max(out.MaxLossBurst, item.MaxLossBurst)
		out.RecoveryMS = math.Max(out.RecoveryMS, item.RecoveryMS)
		out.JitterSamples += item.JitterSamples
		out.JitterMS += item.JitterMS * float64(item.JitterSamples)
		all = append(all, item.Sort...)
	}
	if out.JitterSamples > 0 {
		out.JitterMS = round(out.JitterMS / float64(out.JitterSamples))
	}
	sort.Float64s(all)
	if len(all) > 0 {
		out.LatencyMS = percentiles{
			Min: round(all[0]),
			P50: round(percentile(all, 0.50)),
			P95: round(percentile(all, 0.95)),
			P99: round(percentile(all, 0.99)),
			Max: round(all[len(all)-1]),
		}
	}
	return out
}

func percentile(values []float64, fraction float64) float64 {
	index := int(math.Round(float64(len(values)-1) * fraction))
	return values[index]
}

func round(v float64) float64 {
	return math.Round(v*10) / 10
}

func minDuration(a, b time.Duration) time.Duration {
	if a < 0 {
		return 0
	}
	if a < b {
		return a
	}
	return b
}

func encodeSOCKSDatagram(target *net.UDPAddr, payload []byte) []byte {
	ip := target.IP.To4()
	out := make([]byte, 4+4+2+len(payload))
	out[3] = socksIPv4
	copy(out[4:8], ip)
	binary.BigEndian.PutUint16(out[8:10], uint16(target.Port))
	copy(out[10:], payload)
	return out
}

func openSOCKSUDP(proxy string, timeout time.Duration) (*socksAssociation, error) {
	control, err := net.DialTimeout("tcp", proxy, timeout)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*socksAssociation, error) {
		_ = control.Close()
		return nil, err
	}
	_ = control.SetDeadline(time.Now().Add(timeout))
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(control, method[:]); err != nil {
		return fail(err)
	}
	if !bytes.Equal(method[:], []byte{5, 0}) {
		return fail(errors.New("SOCKS5 proxy rejected no-auth method"))
	}
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return fail(err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(control, reply[:]); err != nil {
		return fail(err)
	}
	if reply[0] != 5 || reply[1] != 0 {
		return fail(fmt.Errorf("SOCKS5 UDP ASSOCIATE failed with code %d", reply[1]))
	}
	host, port, err := readSOCKSAddress(control, reply[3])
	if err != nil {
		return fail(err)
	}
	if host == "0.0.0.0" || host == "" {
		host, _, _ = net.SplitHostPort(control.RemoteAddr().String())
	}
	relay, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return fail(err)
	}
	_ = control.SetDeadline(time.Time{})
	return &socksAssociation{control: control, relay: relay}, nil
}

func readSOCKSAddress(r io.Reader, atyp byte) (string, int, error) {
	switch atyp {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", 0, err
		}
		var port [2]byte
		if _, err := io.ReadFull(r, port[:]); err != nil {
			return "", 0, err
		}
		return net.IP(b[:]).String(), int(binary.BigEndian.Uint16(port[:])), nil
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return "", 0, err
		}
		host := make([]byte, int(size[0]))
		if _, err := io.ReadFull(r, host); err != nil {
			return "", 0, err
		}
		var port [2]byte
		if _, err := io.ReadFull(r, port[:]); err != nil {
			return "", 0, err
		}
		return string(host), int(binary.BigEndian.Uint16(port[:])), nil
	case 4:
		return "", 0, errors.New("IPv6 SOCKS relay is not supported")
	default:
		return "", 0, errors.New("unsupported SOCKS address type")
	}
}

func parseSOCKSDatagram(packet []byte) ([]byte, error) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return nil, errors.New("invalid SOCKS5 UDP datagram")
	}
	offset := 4
	switch packet[3] {
	case 1:
		offset += 4
	case 4:
		offset += 16
	case 3:
		if offset >= len(packet) {
			return nil, errors.New("truncated SOCKS5 UDP domain")
		}
		offset += 1 + int(packet[offset])
	default:
		return nil, errors.New("unsupported SOCKS5 UDP address type")
	}
	offset += 2
	if offset > len(packet) {
		return nil, errors.New("truncated SOCKS5 UDP datagram")
	}
	return packet[offset:], nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
