package tunnel

import (
	"sync"

	"github.com/hashicorp/yamux"
)

type nativeUDPStatus uint8

const (
	nativeUDPUnknown nativeUDPStatus = iota
	nativeUDPProbing
	nativeUDPAvailable
	nativeUDPUnavailable
)

type sessionPool struct {
	max int

	mu       sync.Mutex
	cond     *sync.Cond
	sessions []*tunnelSession
	next     int
}

type tunnelSession struct {
	mux   *yamux.Session
	codec *nativeDatagramCodec
	cid   uint64

	udpMu     sync.RWMutex
	udpStatus nativeUDPStatus
}

func newSessionPool(max int) *sessionPool {
	if max < 1 {
		max = 1
	}
	pool := &sessionPool{max: max}
	pool.cond = sync.NewCond(&pool.mu)
	return pool
}

func (p *sessionPool) add(session *yamux.Session, codec *nativeDatagramCodec) *tunnelSession {
	p.mu.Lock()
	p.pruneLocked()
	if len(p.sessions) >= p.max {
		p.mu.Unlock()
		return nil
	}
	entry := &tunnelSession{mux: session}
	if codec != nil {
		entry.codec = codec
		entry.cid = codec.cid
	} else {
		entry.udpStatus = nativeUDPUnavailable
	}
	p.sessions = append(p.sessions, entry)
	p.cond.Signal()
	p.mu.Unlock()
	go p.watch(session)
	return entry
}

func (s *tunnelSession) beginNativeUDPProbe() bool {
	s.udpMu.Lock()
	defer s.udpMu.Unlock()
	if s.codec == nil || s.udpStatus != nativeUDPUnknown {
		return false
	}
	s.udpStatus = nativeUDPProbing
	return true
}

func (s *tunnelSession) nativeUDPAvailable() bool {
	s.udpMu.RLock()
	defer s.udpMu.RUnlock()
	return s.udpStatus == nativeUDPAvailable
}

func (s *tunnelSession) setNativeUDPStatus(status nativeUDPStatus) {
	s.udpMu.Lock()
	s.udpStatus = status
	s.udpMu.Unlock()
}

func (s *tunnelSession) disableNativeUDP() {
	s.setNativeUDPStatus(nativeUDPUnavailable)
}

func (p *sessionPool) watch(session *yamux.Session) {
	<-session.CloseChan()
	p.mu.Lock()
	p.removeLocked(session)
	p.mu.Unlock()
}

func (p *sessionPool) nextSession() *tunnelSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	for {
		p.pruneLocked()
		if len(p.sessions) > 0 {
			if p.next >= len(p.sessions) {
				p.next = 0
			}
			session := p.sessions[p.next]
			p.next = (p.next + 1) % len(p.sessions)
			return session
		}
		p.cond.Wait()
	}
}

func (p *sessionPool) pruneLocked() {
	live := p.sessions[:0]
	for _, session := range p.sessions {
		if !session.mux.IsClosed() {
			live = append(live, session)
		}
	}
	p.sessions = live
	if p.next >= len(p.sessions) {
		p.next = 0
	}
}

func (p *sessionPool) removeLocked(target *yamux.Session) {
	for index, session := range p.sessions {
		if session.mux != target {
			continue
		}
		copy(p.sessions[index:], p.sessions[index+1:])
		p.sessions = p.sessions[:len(p.sessions)-1]
		if p.next >= len(p.sessions) {
			p.next = 0
		}
		return
	}
}
