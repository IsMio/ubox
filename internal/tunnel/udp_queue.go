package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"
)

const (
	maxUDPFrame       = 65535
	maxUDPBatchFrames = 32
	maxUDPBatchBytes  = 64 * 1024
)

var (
	udpFramePool = sync.Pool{New: func() any {
		b := make([]byte, maxUDPFrame+2)
		return &b
	}}
	udpBatchPool = sync.Pool{New: func() any {
		b := make([]byte, maxUDPBatchBytes)
		return &b
	}}
)

func encodeUDPFrame(payload []byte) (*[]byte, error) {
	if len(payload) == 0 || len(payload) > maxUDPFrame {
		return nil, errors.New("invalid UDP frame size")
	}
	p := udpFramePool.Get().(*[]byte)
	b := (*p)[:len(payload)+2]
	binary.BigEndian.PutUint16(b[:2], uint16(len(payload)))
	copy(b[2:], payload)
	*p = b
	return p, nil
}

func releaseUDPFrame(p *[]byte) {
	if p == nil {
		return
	}
	*p = (*p)[:cap(*p)]
	udpFramePool.Put(p)
}

func writeUDPFrame(w io.Writer, payload []byte) error {
	frame, err := encodeUDPFrame(payload)
	if err != nil {
		return err
	}
	defer releaseUDPFrame(frame)
	return writeFull(w, (*frame)[:len(payload)+2])
}

func readUDPFrameInto(r io.Reader, scratch []byte) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n == 0 {
		return nil, errors.New("empty UDP frame")
	}
	if n > len(scratch) {
		return nil, errors.New("UDP frame exceeds receive buffer")
	}
	if _, err := io.ReadFull(r, scratch[:n]); err != nil {
		return nil, err
	}
	return scratch[:n], nil
}

func readUDPFrame(r io.Reader) ([]byte, error) {
	scratch := make([]byte, maxUDPFrame)
	frame, err := readUDPFrameInto(r, scratch)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), frame...), nil
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(p) {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

type udpQueueDirection string

const (
	udpEntryToExit udpQueueDirection = "entry_to_exit"
	udpExitToEntry udpQueueDirection = "exit_to_entry"
)

type queuedUDPFrame struct {
	frame  *[]byte
	queued time.Time
}

type udpFrameQueue struct {
	writer     io.Writer
	maxPackets int
	maxBytes   int
	maxAge     time.Duration
	direction  udpQueueDirection

	mu     sync.Mutex
	cond   *sync.Cond
	items  []queuedUDPFrame
	bytes  int
	closed bool
	done   chan error
}

func newUDPFrameQueue(cfg Config, writer io.Writer, direction udpQueueDirection) *udpFrameQueue {
	q := &udpFrameQueue{
		writer:     writer,
		maxPackets: cfg.UDPQueuePackets,
		maxBytes:   cfg.UDPQueueBytes,
		maxAge:     time.Duration(cfg.UDPMaxQueueAge),
		direction:  direction,
		done:       make(chan error, 1),
	}
	if q.maxPackets <= 0 {
		q.maxPackets = 32
	}
	if q.maxBytes <= 0 {
		q.maxBytes = 64 * 1024
	}
	if q.maxAge <= 0 {
		q.maxAge = 50 * time.Millisecond
	}
	q.cond = sync.NewCond(&q.mu)
	go q.run()
	return q
}

func (q *udpFrameQueue) enqueue(payload []byte) error {
	frame, err := encodeUDPFrame(payload)
	if err != nil {
		return err
	}
	now := time.Now()

	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		releaseUDPFrame(frame)
		return io.ErrClosedPipe
	}
	q.expireLocked(now)
	for len(q.items) >= q.maxPackets {
		q.dropOldestLocked("queue_full")
	}
	frameSize := len(payload) + 2
	for q.bytes+frameSize > q.maxBytes && len(q.items) > 0 {
		q.dropOldestLocked("queue_bytes")
	}
	q.items = append(q.items, queuedUDPFrame{frame: frame, queued: now})
	q.bytes += frameSize
	processUDPStats.queueDepth.Add(1)
	if q.direction == udpEntryToExit {
		processUDPStats.packetsEntry.Add(1)
		processUDPStats.bytesEntry.Add(uint64(len(payload)))
	} else {
		processUDPStats.packetsExit.Add(1)
		processUDPStats.bytesExit.Add(uint64(len(payload)))
	}
	q.cond.Signal()
	q.mu.Unlock()
	return nil
}

func (q *udpFrameQueue) expireLocked(now time.Time) {
	for len(q.items) > 0 && now.Sub(q.items[0].queued) > q.maxAge {
		q.dropOldestLocked("expired")
	}
}

func (q *udpFrameQueue) dropOldestLocked(reason string) {
	item := q.items[0]
	copy(q.items, q.items[1:])
	q.items = q.items[:len(q.items)-1]
	q.bytes -= len(*item.frame)
	releaseUDPFrame(item.frame)
	processUDPStats.queueDepth.Add(-1)
	processUDPStats.recordDrop(reason)
}

func (q *udpFrameQueue) run() {
	for {
		q.mu.Lock()
		for len(q.items) == 0 && !q.closed {
			q.cond.Wait()
		}
		if q.closed {
			q.releaseAllLocked()
			q.mu.Unlock()
			q.done <- nil
			return
		}
		q.expireLocked(time.Now())
		if len(q.items) == 0 {
			q.mu.Unlock()
			continue
		}

		batchCount := 0
		batchBytes := 0
		for batchCount < len(q.items) && batchCount < maxUDPBatchFrames {
			frameBytes := len(*q.items[batchCount].frame)
			if batchCount > 0 && batchBytes+frameBytes > maxUDPBatchBytes {
				break
			}
			batchBytes += frameBytes
			batchCount++
		}
		batch := append([]queuedUDPFrame(nil), q.items[:batchCount]...)
		copy(q.items, q.items[batchCount:])
		q.items = q.items[:len(q.items)-batchCount]
		q.bytes -= batchBytes
		processUDPStats.queueDepth.Add(-int64(batchCount))
		q.mu.Unlock()

		bufp := udpBatchPool.Get().(*[]byte)
		batchBuf := (*bufp)[:0]
		writeTime := time.Now()
		for _, item := range batch {
			processUDPStats.queueDwell.observe(time.Since(item.queued).Seconds())
			batchBuf = append(batchBuf, (*item.frame)...)
			releaseUDPFrame(item.frame)
		}
		err := writeFull(q.writer, batchBuf)
		processUDPStats.writeBlock.observe(time.Since(writeTime).Seconds())
		*bufp = (*bufp)[:cap(*bufp)]
		udpBatchPool.Put(bufp)
		if err != nil {
			q.mu.Lock()
			q.closed = true
			q.releaseAllLocked()
			q.mu.Unlock()
			q.done <- err
			return
		}
	}
}

func (q *udpFrameQueue) releaseAllLocked() {
	for _, item := range q.items {
		releaseUDPFrame(item.frame)
	}
	if len(q.items) > 0 {
		processUDPStats.queueDepth.Add(-int64(len(q.items)))
	}
	q.items = nil
	q.bytes = 0
}

func (q *udpFrameQueue) Close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *udpFrameQueue) Done() <-chan error {
	return q.done
}
