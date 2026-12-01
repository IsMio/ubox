package tunnel

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type metricsHistogram struct {
	mu      sync.Mutex
	buckets []float64
	counts  []uint64
	count   uint64
	sum     float64
}

func newMetricsHistogram(buckets []float64) metricsHistogram {
	return metricsHistogram{
		buckets: append([]float64(nil), buckets...),
		counts:  make([]uint64, len(buckets)),
	}
}

func (h *metricsHistogram) observe(v float64) {
	h.mu.Lock()
	h.count++
	h.sum += v
	for i, upper := range h.buckets {
		if v <= upper {
			h.counts[i]++
		}
	}
	h.mu.Unlock()
}

func (h *metricsHistogram) snapshot() ([]float64, []uint64, uint64, float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]float64(nil), h.buckets...), append([]uint64(nil), h.counts...), h.count, h.sum
}

type udpMetricsRegistry struct {
	activeAssociations atomic.Int64
	queueDepth         atomic.Int64
	packetsEntry       atomic.Uint64
	packetsExit        atomic.Uint64
	bytesEntry         atomic.Uint64
	bytesExit          atomic.Uint64
	nativePacketsEntry atomic.Uint64
	nativePacketsExit  atomic.Uint64
	nativeBytesEntry   atomic.Uint64
	nativeBytesExit    atomic.Uint64
	resolveHits        atomic.Uint64
	resolveMisses      atomic.Uint64
	dropMu             sync.Mutex
	drops              map[string]uint64
	queueDwell         metricsHistogram
	writeBlock         metricsHistogram
}

var processUDPStats = &udpMetricsRegistry{
	drops:      make(map[string]uint64),
	queueDwell: newMetricsHistogram([]float64{0.001, 0.005, 0.010, 0.025, 0.050, 0.100, 0.250, 0.500, 1}),
	writeBlock: newMetricsHistogram([]float64{0.0001, 0.001, 0.005, 0.010, 0.025, 0.050, 0.100, 0.500, 1}),
}

func (m *udpMetricsRegistry) recordDrop(reason string) {
	m.dropMu.Lock()
	m.drops[reason]++
	m.dropMu.Unlock()
}

func (m *udpMetricsRegistry) dropSnapshot() map[string]uint64 {
	m.dropMu.Lock()
	defer m.dropMu.Unlock()
	out := make(map[string]uint64, len(m.drops))
	for k, v := range m.drops {
		out[k] = v
	}
	return out
}

func (m *udpMetricsRegistry) prometheusText() string {
	var b strings.Builder
	b.WriteString("# HELP return_tunnel_udp_associations_active Current UDP associations.\n")
	b.WriteString("# TYPE return_tunnel_udp_associations_active gauge\n")
	fmt.Fprintf(&b, "return_tunnel_udp_associations_active %d\n", m.activeAssociations.Load())
	b.WriteString("# HELP return_tunnel_udp_queue_depth Current queued UDP frames.\n")
	b.WriteString("# TYPE return_tunnel_udp_queue_depth gauge\n")
	fmt.Fprintf(&b, "return_tunnel_udp_queue_depth %d\n", m.queueDepth.Load())
	b.WriteString("# TYPE return_tunnel_udp_packets_total counter\n")
	fmt.Fprintf(&b, "return_tunnel_udp_packets_total{direction=\"entry_to_exit\"} %d\n", m.packetsEntry.Load())
	fmt.Fprintf(&b, "return_tunnel_udp_packets_total{direction=\"exit_to_entry\"} %d\n", m.packetsExit.Load())
	b.WriteString("# TYPE return_tunnel_udp_bytes_total counter\n")
	fmt.Fprintf(&b, "return_tunnel_udp_bytes_total{direction=\"entry_to_exit\"} %d\n", m.bytesEntry.Load())
	fmt.Fprintf(&b, "return_tunnel_udp_bytes_total{direction=\"exit_to_entry\"} %d\n", m.bytesExit.Load())
	b.WriteString("# TYPE return_tunnel_native_udp_packets_total counter\n")
	fmt.Fprintf(&b, "return_tunnel_native_udp_packets_total{direction=\"entry_to_exit\"} %d\n", m.nativePacketsEntry.Load())
	fmt.Fprintf(&b, "return_tunnel_native_udp_packets_total{direction=\"exit_to_entry\"} %d\n", m.nativePacketsExit.Load())
	b.WriteString("# TYPE return_tunnel_native_udp_bytes_total counter\n")
	fmt.Fprintf(&b, "return_tunnel_native_udp_bytes_total{direction=\"entry_to_exit\"} %d\n", m.nativeBytesEntry.Load())
	fmt.Fprintf(&b, "return_tunnel_native_udp_bytes_total{direction=\"exit_to_entry\"} %d\n", m.nativeBytesExit.Load())
	b.WriteString("# TYPE return_tunnel_udp_resolve_cache_total counter\n")
	fmt.Fprintf(&b, "return_tunnel_udp_resolve_cache_total{result=\"hit\"} %d\n", m.resolveHits.Load())
	fmt.Fprintf(&b, "return_tunnel_udp_resolve_cache_total{result=\"miss\"} %d\n", m.resolveMisses.Load())
	b.WriteString("# TYPE return_tunnel_udp_queue_dropped_total counter\n")
	drops := m.dropSnapshot()
	keys := make([]string, 0, len(drops))
	for k := range drops {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "return_tunnel_udp_queue_dropped_total{reason=%q} %d\n", k, drops[k])
	}
	writeHistogram(&b, "return_tunnel_udp_queue_dwell_seconds", "UDP frame time in the application queue.", &m.queueDwell)
	writeHistogram(&b, "return_tunnel_udp_write_block_seconds", "Time spent blocked writing UDP frames to the carrier.", &m.writeBlock)
	return b.String()
}

func writeHistogram(b *strings.Builder, name, help string, h *metricsHistogram) {
	buckets, counts, count, sum := h.snapshot()
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s histogram\n", name)
	for i, upper := range buckets {
		fmt.Fprintf(b, "%s_bucket{le=%q} %d\n", name, strconv.FormatFloat(upper, 'g', -1, 64), counts[i])
	}
	fmt.Fprintf(b, "%s_bucket{le=\"+Inf\"} %d\n", name, count)
	fmt.Fprintf(b, "%s_sum %g\n", name, sum)
	fmt.Fprintf(b, "%s_count %d\n", name, count)
}

func startMetricsServer(cfg Config, log *slog.Logger) (func(), error) {
	if cfg.MetricsListen == "" {
		return func() {}, nil
	}
	ln, err := net.Listen("tcp", cfg.MetricsListen)
	if err != nil {
		return nil, fmt.Errorf("metrics listener: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(processUDPStats.prometheusText()))
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	srv := &http.Server{Handler: mux}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Warn("metrics server ended", "error", err)
		}
	}()
	log.Info("metrics listening", "address", cfg.MetricsListen)
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}, nil
}
