package tunnel

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	maxUDPFrame       = 65535
	maxUOTFrame       = 1 + 16 + 2 + 2 + maxUDPFrame
	maxUDPBatchFrames = 32
	maxUDPBatchBytes  = 64 * 1024
)

var (
	udpFramePool = sync.Pool{New: func() any {
		buffer := make([]byte, maxUOTFrame)
		return &buffer
	}}
	udpBatchPool = sync.Pool{New: func() any {
		buffer := make([]byte, maxUDPBatchBytes)
		return &buffer
	}}
)

func writeFull(writer io.Writer, payload []byte) error {
	for len(payload) > 0 {
		written, err := writer.Write(payload)
		if err != nil {
			return err
		}
		if written <= 0 || written > len(payload) {
			return io.ErrShortWrite
		}
		payload = payload[written:]
	}
	return nil
}

func marshalUOTFrame(destination target, payload []byte) ([]byte, error) {
	if len(payload) > maxUDPFrame {
		return nil, errors.New("UDP payload exceeds 65535 bytes")
	}
	frame := make([]byte, 0, 1+len(destination.Host)+4+len(payload))
	ip := net.ParseIP(destination.Host)
	switch {
	case ip == nil:
		if len(destination.Host) == 0 || len(destination.Host) > 255 {
			return nil, errors.New("invalid UDP destination domain")
		}
		frame = append(frame, 2, byte(len(destination.Host)))
		frame = append(frame, destination.Host...)
	case ip.To4() != nil:
		frame = append(frame, 0)
		frame = append(frame, ip.To4()...)
	default:
		frame = append(frame, 1)
		frame = append(frame, ip.To16()...)
	}
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], destination.Port)
	frame = append(frame, port[:]...)
	var payloadLength [2]byte
	binary.BigEndian.PutUint16(payloadLength[:], uint16(len(payload)))
	frame = append(frame, payloadLength[:]...)
	frame = append(frame, payload...)
	return frame, nil
}

func readUOTFrame(reader io.Reader, scratch []byte) (target, []byte, error) {
	var family [1]byte
	if _, err := io.ReadFull(reader, family[:]); err != nil {
		return target{}, nil, err
	}
	var host string
	switch family[0] {
	case 0:
		var address [4]byte
		if _, err := io.ReadFull(reader, address[:]); err != nil {
			return target{}, nil, err
		}
		host = net.IP(address[:]).String()
	case 1:
		var address [16]byte
		if _, err := io.ReadFull(reader, address[:]); err != nil {
			return target{}, nil, err
		}
		host = net.IP(address[:]).String()
	case 2:
		var length [1]byte
		if _, err := io.ReadFull(reader, length[:]); err != nil {
			return target{}, nil, err
		}
		if length[0] == 0 {
			return target{}, nil, errors.New("empty UoT destination")
		}
		address := make([]byte, int(length[0]))
		if _, err := io.ReadFull(reader, address); err != nil {
			return target{}, nil, err
		}
		host = string(address)
	default:
		return target{}, nil, errors.New("invalid UoT address family")
	}
	var port [2]byte
	if _, err := io.ReadFull(reader, port[:]); err != nil {
		return target{}, nil, err
	}
	var length [2]byte
	if _, err := io.ReadFull(reader, length[:]); err != nil {
		return target{}, nil, err
	}
	payloadLength := int(binary.BigEndian.Uint16(length[:]))
	if payloadLength > len(scratch) {
		return target{}, nil, errors.New("UoT payload exceeds receive buffer")
	}
	if _, err := io.ReadFull(reader, scratch[:payloadLength]); err != nil {
		return target{}, nil, err
	}
	return target{
		Host: host,
		Port: binary.BigEndian.Uint16(port[:]),
	}, scratch[:payloadLength], nil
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

func newUDPFrameQueue(
	cfg Config,
	writer io.Writer,
	direction udpQueueDirection,
) *udpFrameQueue {
	queue := &udpFrameQueue{
		writer:     writer,
		maxPackets: cfg.UDPQueuePackets,
		maxBytes:   cfg.UDPQueueBytes,
		maxAge:     time.Duration(cfg.UDPMaxQueueAge),
		direction:  direction,
		done:       make(chan error, 1),
	}
	if queue.maxPackets <= 0 {
		queue.maxPackets = 32
	}
	if queue.maxBytes <= 0 {
		queue.maxBytes = 64 * 1024
	}
	if queue.maxAge <= 0 {
		queue.maxAge = 50 * time.Millisecond
	}
	queue.cond = sync.NewCond(&queue.mu)
	go queue.run()
	return queue
}

func (q *udpFrameQueue) enqueue(frame []byte) error {
	if len(frame) == 0 || len(frame) > maxUOTFrame {
		return errors.New("invalid UoT frame size")
	}
	if len(frame) > q.maxBytes {
		processUDPStats.recordDrop("packet_too_large")
		return nil
	}
	bufferPointer := udpFramePool.Get().(*[]byte)
	buffer := (*bufferPointer)[:len(frame)]
	copy(buffer, frame)

	now := time.Now()
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		releaseUDPFrame(bufferPointer)
		return io.ErrClosedPipe
	}
	q.expireLocked(now)
	for len(q.items) >= q.maxPackets {
		q.dropOldestLocked("queue_full")
	}
	for q.bytes+len(buffer) > q.maxBytes && len(q.items) > 0 {
		q.dropOldestLocked("queue_bytes")
	}
	q.items = append(q.items, queuedUDPFrame{frame: bufferPointer, queued: now})
	q.bytes += len(buffer)
	processUDPStats.queueDepth.Add(1)
	if q.direction == udpEntryToExit {
		processUDPStats.packetsEntry.Add(1)
		processUDPStats.bytesEntry.Add(uint64(len(frame)))
	} else {
		processUDPStats.packetsExit.Add(1)
		processUDPStats.bytesExit.Add(uint64(len(frame)))
	}
	q.cond.Signal()
	q.mu.Unlock()
	return nil
}

func releaseUDPFrame(frame *[]byte) {
	if frame == nil {
		return
	}
	*frame = (*frame)[:cap(*frame)]
	udpFramePool.Put(frame)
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

		bufferPointer := udpBatchPool.Get().(*[]byte)
		batchBuffer := (*bufferPointer)[:0]
		writeTime := time.Now()
		for _, item := range batch {
			processUDPStats.queueDwell.observe(time.Since(item.queued).Seconds())
			batchBuffer = append(batchBuffer, (*item.frame)...)
			releaseUDPFrame(item.frame)
		}
		err := writeFull(q.writer, batchBuffer)
		processUDPStats.writeBlock.observe(time.Since(writeTime).Seconds())
		*bufferPointer = (*bufferPointer)[:cap(*bufferPointer)]
		udpBatchPool.Put(bufferPointer)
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
