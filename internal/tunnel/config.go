package tunnel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, e := time.ParseDuration(n.Value)
	if e != nil {
		return e
	}
	*d = Duration(v)
	return nil
}

type TLSConfig struct {
	CertFile    string `yaml:"cert_file"`
	KeyFile     string `yaml:"key_file"`
	PeerSPKIPin string `yaml:"peer_spki_pin"`
}
type SingBoxConfig struct {
	ConfigFile     string `yaml:"config_file"`
	TunnelOutbound string `yaml:"tunnel_outbound"`
}
type Config struct {
	Role               string         `yaml:"role"`
	Listen             string         `yaml:"listen"`
	TunnelListen       string         `yaml:"tunnel_listen"`
	Server             string         `yaml:"server"`
	ServerDialSOCKS5   string         `yaml:"server_dial_socks5"`
	DialSOCKS5         string         `yaml:"dial_socks5"`
	TLS                TLSConfig      `yaml:"tls"`
	TokenEnv           string         `yaml:"token_env"`
	MaxSessions        int            `yaml:"max_sessions"`
	MaxStreams         int            `yaml:"max_streams"`
	IdleTimeout        Duration       `yaml:"idle_timeout"`
	ConnectTimeout     Duration       `yaml:"connect_timeout"`
	DenyPrivate        bool           `yaml:"deny_private"`
	UDPQueuePackets    int            `yaml:"udp_queue_packets"`
	UDPQueueBytes      int            `yaml:"udp_queue_bytes"`
	UDPMaxQueueAge     Duration       `yaml:"udp_max_queue_age"`
	UDPResolveCacheTTL Duration       `yaml:"udp_resolve_cache_ttl"`
	UDPKeepAlive       Duration       `yaml:"udp_keepalive"`
	UDPDatagramMaxAge  Duration       `yaml:"udp_datagram_max_age"`
	UDPDatagramMTU     int            `yaml:"udp_datagram_mtu"`
	MetricsListen      string         `yaml:"metrics_listen"`
	UDPTransport       string         `yaml:"udp_transport"`
	SingBox            *SingBoxConfig `yaml:"sing_box"`
}

var envPattern = regexp.MustCompile(`\$\{([A-Z_][A-Z0-9_]*)\}`)

func LoadConfig(path string) (Config, error) {
	var c Config
	b, e := os.ReadFile(path)
	if e != nil {
		return c, e
	}
	x := envPattern.ReplaceAllStringFunc(string(b), func(s string) string { return os.Getenv(s[2 : len(s)-1]) })
	if e = yaml.Unmarshal([]byte(x), &c); e != nil {
		return c, e
	}
	if e = c.Validate(); e != nil {
		return c, e
	}
	if c.MaxSessions == 0 {
		c.MaxSessions = 2
	}
	if c.MaxSessions < 1 || c.MaxSessions > 4 {
		return c, errors.New("max_sessions must be 1..4")
	}
	if c.MaxStreams == 0 {
		c.MaxStreams = 4096
	}
	if c.MaxStreams < 1 {
		return c, errors.New("max_streams must be positive")
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = Duration(120 * time.Second)
	}
	if c.ConnectTimeout == 0 {
		c.ConnectTimeout = Duration(10 * time.Second)
	}
	if c.UDPQueuePackets == 0 {
		c.UDPQueuePackets = 32
	}
	if c.UDPQueuePackets < 1 || c.UDPQueuePackets > 256 {
		return c, errors.New("udp_queue_packets must be 1..256")
	}
	if c.UDPQueueBytes == 0 {
		c.UDPQueueBytes = 64 * 1024
	}
	if c.UDPQueueBytes < 64*1024 || c.UDPQueueBytes > 64*1024*1024 {
		return c, errors.New("udp_queue_bytes must be 65536..67108864")
	}
	if c.UDPMaxQueueAge == 0 {
		c.UDPMaxQueueAge = Duration(50 * time.Millisecond)
	}
	if c.UDPMaxQueueAge < Duration(time.Millisecond) || c.UDPMaxQueueAge > Duration(5*time.Second) {
		return c, errors.New("udp_max_queue_age must be 1ms..5s")
	}
	if c.UDPResolveCacheTTL == 0 {
		c.UDPResolveCacheTTL = Duration(60 * time.Second)
	}
	if c.UDPResolveCacheTTL < Duration(time.Second) || c.UDPResolveCacheTTL > Duration(24*time.Hour) {
		return c, errors.New("udp_resolve_cache_ttl must be 1s..24h")
	}
	if c.UDPKeepAlive == 0 {
		c.UDPKeepAlive = Duration(20 * time.Second)
	}
	if c.UDPKeepAlive < Duration(time.Second) || c.UDPKeepAlive > Duration(5*time.Minute) {
		return c, errors.New("udp_keepalive must be 1s..5m")
	}
	if c.UDPDatagramMaxAge == 0 {
		c.UDPDatagramMaxAge = Duration(500 * time.Millisecond)
	}
	if c.UDPDatagramMaxAge < Duration(50*time.Millisecond) || c.UDPDatagramMaxAge > Duration(5*time.Second) {
		return c, errors.New("udp_datagram_max_age must be 50ms..5s")
	}
	if c.UDPDatagramMTU == 0 {
		c.UDPDatagramMTU = 1200
	}
	if c.UDPDatagramMTU < 576 || c.UDPDatagramMTU > 1400 {
		return c, errors.New("udp_datagram_mtu must be 576..1400")
	}
	if c.UDPTransport == "" {
		c.UDPTransport = "tcp"
	}
	if c.UDPTransport != "tcp" && c.UDPTransport != "auto" {
		return c, errors.New("udp_transport must be tcp or auto")
	}
	return c, nil
}
func (c Config) Validate() error {
	if c.Role != "entry" && c.Role != "exit" {
		return errors.New("role must be entry or exit")
	}
	if c.SingBox != nil {
		if c.Role != "exit" {
			return errors.New("sing_box is only supported on the exit role")
		}
		if strings.TrimSpace(c.SingBox.ConfigFile) == "" {
			return errors.New("sing_box.config_file is required")
		}
		if c.ServerDialSOCKS5 != "" || c.DialSOCKS5 != "" {
			return errors.New("sing_box cannot be combined with server_dial_socks5 or dial_socks5")
		}
	}
	if c.TokenEnv == "" || os.Getenv(c.TokenEnv) == "" {
		return errors.New("token environment variable is missing")
	}
	if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
		return errors.New("TLS certificate and key are required")
	}
	if _, e := parsePin(c.TLS.PeerSPKIPin); e != nil {
		return fmt.Errorf("peer pin: %w", e)
	}
	if c.Role == "entry" && (c.Listen == "" || c.TunnelListen == "") {
		return errors.New("entry requires listen and tunnel_listen")
	}
	if c.Role == "exit" && c.Server == "" {
		return errors.New("exit requires server")
	}
	return nil
}
func parsePin(s string) ([32]byte, error) {
	var p [32]byte
	b, e := hex.DecodeString(strings.ReplaceAll(strings.ReplaceAll(s, ":", ""), " ", ""))
	if e != nil || len(b) != sha256.Size {
		return p, errors.New("expected 32-byte SHA-256 hex digest")
	}
	copy(p[:], b)
	return p, nil
}
