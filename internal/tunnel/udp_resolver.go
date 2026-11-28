package tunnel

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"time"
)

type cachedUDPTarget struct {
	target  target
	expires time.Time
}

type udpTargetResolver struct {
	denyPrivate bool
	ttl         time.Duration
	lookup      func(string) ([]net.IP, error)
	now         func() time.Time

	mu    sync.Mutex
	cache map[string]cachedUDPTarget
}

func newUDPTargetResolver(denyPrivate bool, ttl time.Duration) *udpTargetResolver {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	return &udpTargetResolver{
		denyPrivate: denyPrivate,
		ttl:         ttl,
		lookup:      net.LookupIP,
		now:         time.Now,
		cache:       make(map[string]cachedUDPTarget),
	}
}

func (r *udpTargetResolver) resolve(dst target) (target, error) {
	key := net.JoinHostPort(dst.Host, strconv.Itoa(int(dst.Port)))
	r.mu.Lock()
	if cached, found := r.cache[key]; found {
		if cached.expires.IsZero() || r.now().Before(cached.expires) {
			r.mu.Unlock()
			processUDPStats.resolveHits.Add(1)
			return cached.target, nil
		}
		delete(r.cache, key)
	}
	r.mu.Unlock()
	processUDPStats.resolveMisses.Add(1)

	if ip := net.ParseIP(dst.Host); ip != nil {
		v4 := ip.To4()
		if v4 == nil {
			return target{}, errors.New("UDP target has no IPv4 address")
		}
		if r.denyPrivate && deniedIP(v4) {
			return target{}, errors.New("destination denied")
		}
		resolved := target{Host: v4.String(), Port: dst.Port}
		r.store(key, cachedUDPTarget{target: resolved})
		return resolved, nil
	}

	ips, err := r.lookup(dst.Host)
	if err != nil {
		return target{}, err
	}
	if len(ips) == 0 {
		return target{}, errors.New("no addresses")
	}
	if r.denyPrivate {
		for _, ip := range ips {
			if deniedIP(ip) {
				return target{}, errors.New("destination denied")
			}
		}
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			resolved := target{Host: v4.String(), Port: dst.Port}
			r.store(key, cachedUDPTarget{
				target:  resolved,
				expires: r.now().Add(r.ttl),
			})
			return resolved, nil
		}
	}
	return target{}, errors.New("UDP target has no IPv4 address")
}

func (r *udpTargetResolver) store(key string, value cachedUDPTarget) {
	r.mu.Lock()
	r.cache[key] = value
	r.mu.Unlock()
}

func resolveUDPTarget(dst target, denyPrivate bool) (target, error) {
	return newUDPTargetResolver(denyPrivate, 60*time.Second).resolve(dst)
}
