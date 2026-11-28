package tunnel

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingWriter struct {
	mu     sync.Mutex
	writes [][]byte
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, append([]byte(nil), p...))
	w.mu.Unlock()
	return len(p), nil
}

func (w *recordingWriter) snapshot() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([][]byte, len(w.writes))
	for i := range w.writes {
		out[i] = append([]byte(nil), w.writes[i]...)
	}
	return out
}

type blockingRecordingWriter struct {
	firstStarted chan struct{}
	releaseFirst chan struct{}
	startOnce    sync.Once

	mu     sync.Mutex
	writes [][]byte
}

func newBlockingRecordingWriter() *blockingRecordingWriter {
	return &blockingRecordingWriter{
		firstStarted: make(chan struct{}),
		releaseFirst: make(chan struct{}),
	}
}

func (w *blockingRecordingWriter) Write(p []byte) (int, error) {
	w.startOnce.Do(func() {
		close(w.firstStarted)
		<-w.releaseFirst
	})
	w.mu.Lock()
	w.writes = append(w.writes, append([]byte(nil), p...))
	w.mu.Unlock()
	return len(p), nil
}

func (w *blockingRecordingWriter) snapshot() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([][]byte, len(w.writes))
	for i := range w.writes {
		out[i] = append([]byte(nil), w.writes[i]...)
	}
	return out
}

func testUDPConfig() Config {
	return Config{
		UDPQueuePackets:    32,
		UDPQueueBytes:      64 * 1024,
		UDPMaxQueueAge:     Duration(50 * time.Millisecond),
		UDPResolveCacheTTL: Duration(time.Minute),
		UDPKeepAlive:       Duration(20 * time.Second),
	}
}

func TestWriteUDPFrameIsSingleContiguousWrite(t *testing.T) {
	var w recordingWriter
	if err := writeUDPFrame(&w, []byte("packet")); err != nil {
		t.Fatal(err)
	}
	writes := w.snapshot()
	if len(writes) != 1 {
		t.Fatalf("got %d writes, want 1", len(writes))
	}
	if !bytes.Equal(writes[0][2:], []byte("packet")) {
		t.Fatalf("unexpected write: %v", writes[0])
	}
}

func TestReadUDPFrameRejectsTruncatedPayload(t *testing.T) {
	stream := bytes.NewReader([]byte{0, 5, 'a', 'b'})
	if _, err := readUDPFrame(stream); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v, want unexpected EOF", err)
	}
}

type partialWriter struct {
	bytes.Buffer
	max int
}

func (w *partialWriter) Write(p []byte) (int, error) {
	if len(p) > w.max {
		p = p[:w.max]
	}
	return w.Buffer.Write(p)
}

type zeroWriter struct{}

func (zeroWriter) Write([]byte) (int, error) { return 0, nil }

func TestWriteFullHandlesPartialWritesAndRejectsNoProgress(t *testing.T) {
	var w partialWriter
	w.max = 3
	want := []byte("partial-write")
	if err := writeFull(&w, want); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Bytes(), want) {
		t.Fatalf("got %q want %q", w.Bytes(), want)
	}
	if err := writeFull(zeroWriter{}, want); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("got %v, want io.ErrShortWrite", err)
	}
}

func TestUDPFrameAcceptsMaximumPayload(t *testing.T) {
	payload := bytes.Repeat([]byte{0xa5}, maxUDPFrame)
	var stream bytes.Buffer
	if err := writeUDPFrame(&stream, payload); err != nil {
		t.Fatal(err)
	}
	got, err := readUDPFrame(&stream)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("64 KiB boundary payload changed")
	}
}

func TestUDPQueueDropsOldestWhenFull(t *testing.T) {
	cfg := testUDPConfig()
	cfg.UDPQueuePackets = 2
	cfg.UDPMaxQueueAge = Duration(time.Minute)
	w := newBlockingRecordingWriter()
	q := newUDPFrameQueue(cfg, w, udpEntryToExit)
	defer q.Close()

	if err := q.enqueue([]byte("one")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.firstStarted:
	case <-time.After(time.Second):
		t.Fatal("writer did not start")
	}
	for _, payload := range []string{"two", "three", "four"} {
		if err := q.enqueue([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	close(w.releaseFirst)

	var gotPayloads []string
	deadline := time.Now().Add(time.Second)
	for len(gotPayloads) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		gotPayloads = gotPayloads[:0]
		writes := w.snapshot()
		for _, write := range writes[1:] {
			reader := bytes.NewReader(write)
			for reader.Len() > 0 {
				frame, err := readUDPFrame(reader)
				if err != nil {
					t.Fatalf("decode write %x: %v", write, err)
				}
				gotPayloads = append(gotPayloads, string(frame))
			}
		}
	}
	if strings.Join(gotPayloads, ",") != "three,four" {
		t.Fatalf("got payloads %v, want [three four]", gotPayloads)
	}
}

func TestUDPQueueExpiresStalePackets(t *testing.T) {
	cfg := testUDPConfig()
	cfg.UDPQueuePackets = 8
	cfg.UDPMaxQueueAge = Duration(10 * time.Millisecond)
	w := newBlockingRecordingWriter()
	q := newUDPFrameQueue(cfg, w, udpEntryToExit)
	defer q.Close()

	if err := q.enqueue([]byte("active")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.firstStarted:
	case <-time.After(time.Second):
		t.Fatal("writer did not start")
	}
	if err := q.enqueue([]byte("stale")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := q.enqueue([]byte("fresh")); err != nil {
		t.Fatal(err)
	}
	close(w.releaseFirst)

	deadline := time.Now().Add(time.Second)
	for len(w.snapshot()) < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	writes := w.snapshot()
	if len(writes) != 2 {
		t.Fatalf("got %d writes, want 2", len(writes))
	}
	reader := bytes.NewReader(writes[1])
	got, err := readUDPFrame(reader)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "fresh" {
		t.Fatalf("got %q, want fresh", got)
	}
}

func TestUDPTargetResolverCachesWithTTL(t *testing.T) {
	now := time.Unix(100, 0)
	lookups := 0
	r := newUDPTargetResolver(true, time.Second)
	r.now = func() time.Time { return now }
	r.lookup = func(host string) ([]net.IP, error) {
		lookups++
		return []net.IP{net.ParseIP("8.8.8.8")}, nil
	}

	first, err := r.resolve(target{Host: "game.example", Port: 9000})
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.resolve(target{Host: "game.example", Port: 9000})
	if err != nil {
		t.Fatal(err)
	}
	if first != second || lookups != 1 {
		t.Fatalf("cache miss: first=%+v second=%+v lookups=%d", first, second, lookups)
	}
	now = now.Add(2 * time.Second)
	if _, err := r.resolve(target{Host: "game.example", Port: 9000}); err != nil {
		t.Fatal(err)
	}
	if lookups != 2 {
		t.Fatalf("expired cache performed %d lookups, want 2", lookups)
	}
}

func TestUDPTargetResolverNeverBypassesDeniedAddress(t *testing.T) {
	r := newUDPTargetResolver(true, time.Minute)
	r.lookup = func(string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	if _, err := r.resolve(target{Host: "internal.example", Port: 9000}); err == nil {
		t.Fatal("expected private destination rejection")
	}
}

func TestLoadConfigUDPLowLatencyDefaults(t *testing.T) {
	t.Setenv("TUNNEL_TOKEN", strings.Repeat("x", 32))
	path := filepath.Join(t.TempDir(), "entry.yaml")
	source := `role: entry
listen: 127.0.0.1:1080
tunnel_listen: 0.0.0.0:8443
token_env: TUNNEL_TOKEN
tls:
  cert_file: cert.pem
  key_file: key.pem
  peer_spki_pin: 0000000000000000000000000000000000000000000000000000000000000000
`
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UDPQueuePackets != 32 || cfg.UDPQueueBytes != 64*1024 {
		t.Fatalf("unexpected UDP queue defaults: %+v", cfg)
	}
	if time.Duration(cfg.UDPMaxQueueAge) != 50*time.Millisecond {
		t.Fatalf("unexpected max queue age: %s", time.Duration(cfg.UDPMaxQueueAge))
	}
	if time.Duration(cfg.UDPResolveCacheTTL) != time.Minute {
		t.Fatalf("unexpected resolve cache TTL: %s", time.Duration(cfg.UDPResolveCacheTTL))
	}
	if time.Duration(cfg.UDPKeepAlive) != 20*time.Second || cfg.UDPTransport != "tcp" {
		t.Fatalf("unexpected UDP transport defaults: %+v", cfg)
	}
	if time.Duration(cfg.UDPDatagramMaxAge) != 500*time.Millisecond || cfg.UDPDatagramMTU != 1200 {
		t.Fatalf("unexpected native UDP defaults: %+v", cfg)
	}
}

func TestLoadConfigRejectsInvalidUDPOptions(t *testing.T) {
	t.Setenv("TUNNEL_TOKEN", strings.Repeat("x", 32))
	base := `role: entry
listen: 127.0.0.1:1080
tunnel_listen: 127.0.0.1:8443
token_env: TUNNEL_TOKEN
tls:
  cert_file: cert.pem
  key_file: key.pem
  peer_spki_pin: 0000000000000000000000000000000000000000000000000000000000000000
`
	for name, addition := range map[string]string{
		"packets":       "udp_queue_packets: 257\n",
		"bytes":         "udp_queue_bytes: 1024\n",
		"queue_age":     "udp_max_queue_age: 6s\n",
		"resolve_ttl":   "udp_resolve_cache_ttl: -1s\n",
		"keepalive":     "udp_keepalive: 500ms\n",
		"datagram_age":  "udp_datagram_max_age: 10ms\n",
		"mtu":           "udp_datagram_mtu: 500\n",
		"udp_transport": "udp_transport: quic\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "entry.yaml")
			if err := os.WriteFile(path, []byte(base+addition), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadConfig(path); err == nil {
				t.Fatalf("invalid %s option was accepted", name)
			}
		})
	}
}
