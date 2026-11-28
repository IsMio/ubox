package tunnel

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const alpn = "return-tunnel/1"

func tlsConfig(c Config, server bool) (*tls.Config, error) {
	cert, e := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile)
	if e != nil {
		return nil, e
	}
	peerPin, e := parsePin(c.TLS.PeerSPKIPin)
	if e != nil {
		return nil, e
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{alpn}, ClientAuth: tls.RequireAnyClientCert}
	if server {
		cfg.ClientCAs = x509.NewCertPool()
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error { return verifyPin(raw, peerPin) }
	} else {
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != alpn {
				return errors.New("ALPN mismatch")
			}
			if len(cs.PeerCertificates) < 1 {
				return errors.New("peer certificate required")
			}
			h := sha256.Sum256(mustPKIX(cs.PeerCertificates[0]))
			if subtle.ConstantTimeCompare(h[:], peerPin[:]) != 1 {
				return errors.New("server SPKI pin mismatch")
			}
			return nil
		}
	}
	if server {
		cfg.GetConfigForClient = nil
	}
	return cfg, nil
}
func mustPKIX(c *x509.Certificate) []byte { b, _ := x509.MarshalPKIXPublicKey(c.PublicKey); return b }
func verifyPin(raw [][]byte, pin [32]byte) error {
	if len(raw) == 0 {
		return errors.New("client certificate required")
	}
	cert, e := x509.ParseCertificate(raw[0])
	if e != nil {
		return e
	}
	h := sha256.Sum256(mustPKIX(cert))
	if subtle.ConstantTimeCompare(h[:], pin[:]) != 1 {
		return errors.New("client SPKI pin mismatch")
	}
	return nil
}

var nonceSeen = struct {
	sync.Mutex
	m map[[32]byte]time.Time
}{m: make(map[[32]byte]time.Time)}

func appHandshake(conn net.Conn, token string, server bool) error {
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if server {
		var prefix [46]byte
		if _, e := io.ReadFull(conn, prefix[:]); e != nil {
			return e
		}
		if string(prefix[:4]) != "RTN1" {
			return errors.New("bad handshake magic")
		}
		ts := int64(binary.BigEndian.Uint64(prefix[4:12]))
		if d := time.Since(time.Unix(ts, 0)); d < -30*time.Second || d > 30*time.Second {
			return errors.New("handshake timestamp out of range")
		}
		var tl [2]byte
		if _, e := io.ReadFull(conn, tl[:]); e != nil {
			return e
		}
		n := int(binary.BigEndian.Uint16(tl[:]))
		if n < 16 || n > 256 {
			return errors.New("invalid token length")
		}
		tb := make([]byte, n)
		if _, e := io.ReadFull(conn, tb); e != nil {
			return e
		}
		if subtle.ConstantTimeCompare(tb, []byte(token)) != 1 {
			return errors.New("authentication failed")
		}
		h := sha256.Sum256(prefix[12:46])
		nonceSeen.Lock()
		now := time.Now()
		for k, t := range nonceSeen.m {
			if now.Sub(t) > time.Minute {
				delete(nonceSeen.m, k)
			}
		}
		if _, ok := nonceSeen.m[h]; ok {
			nonceSeen.Unlock()
			return errors.New("replayed handshake nonce")
		}
		nonceSeen.m[h] = now
		nonceSeen.Unlock()
		_, e := conn.Write([]byte("OKAY"))
		return e
	}
	if len(token) < 16 || len(token) > 256 {
		return errors.New("token must be 16..256 bytes")
	}
	b := make([]byte, 46+2+len(token))
	copy(b[:4], "RTN1")
	binary.BigEndian.PutUint64(b[4:12], uint64(time.Now().Unix()))
	if _, e := rand.Read(b[12:46]); e != nil {
		return e
	}
	binary.BigEndian.PutUint16(b[46:48], uint16(len(token)))
	copy(b[48:], token)
	if _, e := conn.Write(b); e != nil {
		return e
	}
	var r [4]byte
	_, e := io.ReadFull(conn, r[:])
	if e != nil {
		return e
	}
	if string(r[:]) != "OKAY" {
		return errors.New("server rejected handshake")
	}
	return nil
}
func env(key string) string { return os.Getenv(key) }
