package tunnel

import (
	"sync"

	"github.com/hashicorp/yamux"
)

type sessionPool struct {
	max int

	mu       sync.Mutex
	cond     *sync.Cond
	sessions []*tunnelSession
	next     int
}

type tunnelSession struct {
	mux *yamux.Session
}

func newSessionPool(max int) *sessionPool {
	if max < 1 {
		max = 1
	}
	pool := &sessionPool{max: max}
	pool.cond = sync.NewCond(&pool.mu)
	return pool
}

func (p *sessionPool) add(session *yamux.Session) *tunnelSession {
	p.mu.Lock()
	p.pruneLocked()
	if len(p.sessions) >= p.max {
		p.mu.Unlock()
		return nil
	}
	entry := &tunnelSession{mux: session}
	p.sessions = append(p.sessions, entry)
	p.cond.Signal()
	p.mu.Unlock()
	go p.watch(session)
	return entry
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
