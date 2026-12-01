package tunnel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"time"
)

type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return errors.New("duration must be a JSON string")
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

type TLSConfig struct {
	CertFile    string `json:"cert_file"`
	KeyFile     string `json:"key_file"`
	PeerSPKIPin string `json:"peer_spki_pin"`
}

type Config struct {
	Role                string          `json:"role"`
	Listen              string          `json:"listen,omitempty"`
	TunnelListen        string          `json:"tunnel_listen,omitempty"`
	Server              string          `json:"server,omitempty"`
	ApplicationOutbound string          `json:"application_outbound,omitempty"`
	TunnelOutbound      string          `json:"tunnel_outbound,omitempty"`
	Outbounds           json.RawMessage `json:"outbounds,omitempty"`
	TLS                 TLSConfig       `json:"tls"`
	TokenEnv            string          `json:"token_env"`
	MaxSessions         int             `json:"max_sessions,omitempty"`
	MaxStreams          int             `json:"max_streams,omitempty"`
	IdleTimeout         Duration        `json:"idle_timeout,omitempty"`
	ConnectTimeout      Duration        `json:"connect_timeout,omitempty"`
	DenyPrivate         bool            `json:"deny_private,omitempty"`
	UDPQueuePackets     int             `json:"udp_queue_packets,omitempty"`
	UDPQueueBytes       int             `json:"udp_queue_bytes,omitempty"`
	UDPMaxQueueAge      Duration        `json:"udp_max_queue_age,omitempty"`
	UDPResolveCacheTTL  Duration        `json:"udp_resolve_cache_ttl,omitempty"`
	UDPKeepAlive        Duration        `json:"udp_keepalive,omitempty"`
	UDPDatagramMaxAge   Duration        `json:"udp_datagram_max_age,omitempty"`
	UDPDatagramMTU      int             `json:"udp_datagram_mtu,omitempty"`
	UDPTransport        string          `json:"udp_transport,omitempty"`
	MetricsListen       string          `json:"metrics_listen,omitempty"`
}

var envPattern = regexp.MustCompile(`\$\{([A-Z_][A-Z0-9_]*)\}`)

func LoadConfig(path string) (Config, error) {
	var cfg Config
	content, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err = validateJSONDocument(content); err != nil {
		return cfg, fmt.Errorf("parse JSON configuration: %w", err)
	}

	var document any
	documentDecoder := json.NewDecoder(bytes.NewReader(content))
	documentDecoder.UseNumber()
	if err = documentDecoder.Decode(&document); err != nil {
		return cfg, fmt.Errorf("parse JSON configuration: %w", err)
	}
	document, err = expandJSONEnvironment(document)
	if err != nil {
		return cfg, err
	}
	content, err = json.Marshal(document)
	if err != nil {
		return cfg, fmt.Errorf("encode expanded configuration: %w", err)
	}

	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("decode JSON configuration: %w", err)
	}
	if err = ensureJSONEOF(decoder); err != nil {
		return cfg, fmt.Errorf("decode JSON configuration: %w", err)
	}
	cfg.applyDefaults()
	if err = cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func validateJSONDocument(content []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.UseNumber()
	if err := scanJSONValue(decoder, "$"); err != nil {
		return err
	}
	return ensureJSONEOF(decoder)
}

func scanJSONValue(decoder *json.Decoder, path string) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if _, found := seen[key]; found {
				return fmt.Errorf("duplicate field %s.%s", path, key)
			}
			seen[key] = struct{}{}
			if err = scanJSONValue(decoder, path+"."+key); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		index := 0
		for decoder.More() {
			if err = scanJSONValue(decoder, fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
			index++
		}
		end, err := decoder.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
	return nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func expandJSONEnvironment(value any) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			expanded, err := expandJSONEnvironment(item)
			if err != nil {
				return nil, err
			}
			typed[key] = expanded
		}
		return typed, nil
	case []any:
		for index, item := range typed {
			expanded, err := expandJSONEnvironment(item)
			if err != nil {
				return nil, err
			}
			typed[index] = expanded
		}
		return typed, nil
	case string:
		var missing string
		expanded := envPattern.ReplaceAllStringFunc(typed, func(match string) string {
			name := match[2 : len(match)-1]
			replacement, found := os.LookupEnv(name)
			if !found && missing == "" {
				missing = name
			}
			return replacement
		})
		if missing != "" {
			return nil, fmt.Errorf("environment variable %s is not set", missing)
		}
		return expanded, nil
	default:
		return value, nil
	}
}

func (c *Config) applyDefaults() {
	if c.MaxSessions == 0 {
		c.MaxSessions = 2
	}
	if c.MaxStreams == 0 {
		c.MaxStreams = 4096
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
	if c.UDPQueueBytes == 0 {
		c.UDPQueueBytes = 64 * 1024
	}
	if c.UDPMaxQueueAge == 0 {
		c.UDPMaxQueueAge = Duration(50 * time.Millisecond)
	}
	if c.UDPResolveCacheTTL == 0 {
		c.UDPResolveCacheTTL = Duration(60 * time.Second)
	}
	if c.UDPKeepAlive == 0 {
		c.UDPKeepAlive = Duration(20 * time.Second)
	}
	if c.UDPDatagramMaxAge == 0 {
		c.UDPDatagramMaxAge = Duration(500 * time.Millisecond)
	}
	if c.UDPDatagramMTU == 0 {
		c.UDPDatagramMTU = 1200
	}
	if c.UDPTransport == "" {
		c.UDPTransport = "tcp"
	}
}

func (c Config) Validate() error {
	if c.Role != "entry" && c.Role != "exit" {
		return errors.New("role must be entry or exit")
	}
	if c.TokenEnv == "" || os.Getenv(c.TokenEnv) == "" {
		return errors.New("token environment variable is missing")
	}
	if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
		return errors.New("TLS certificate and key are required")
	}
	if _, err := parsePin(c.TLS.PeerSPKIPin); err != nil {
		return fmt.Errorf("peer pin: %w", err)
	}
	if c.MaxSessions < 1 || c.MaxSessions > 4 {
		return errors.New("max_sessions must be 1..4")
	}
	if c.MaxStreams < 1 {
		return errors.New("max_streams must be positive")
	}
	if c.IdleTimeout < Duration(time.Second) || c.IdleTimeout > Duration(24*time.Hour) {
		return errors.New("idle_timeout must be 1s..24h")
	}
	if c.ConnectTimeout < Duration(time.Millisecond) || c.ConnectTimeout > Duration(5*time.Minute) {
		return errors.New("connect_timeout must be 1ms..5m")
	}
	if c.UDPQueuePackets < 1 || c.UDPQueuePackets > 256 {
		return errors.New("udp_queue_packets must be 1..256")
	}
	if c.UDPQueueBytes < 64*1024 || c.UDPQueueBytes > 64*1024*1024 {
		return errors.New("udp_queue_bytes must be 65536..67108864")
	}
	if c.UDPMaxQueueAge < Duration(time.Millisecond) || c.UDPMaxQueueAge > Duration(5*time.Second) {
		return errors.New("udp_max_queue_age must be 1ms..5s")
	}
	if c.UDPResolveCacheTTL < Duration(time.Second) || c.UDPResolveCacheTTL > Duration(24*time.Hour) {
		return errors.New("udp_resolve_cache_ttl must be 1s..24h")
	}
	if c.UDPKeepAlive < Duration(time.Second) || c.UDPKeepAlive > Duration(5*time.Minute) {
		return errors.New("udp_keepalive must be 1s..5m")
	}
	if c.UDPDatagramMaxAge < Duration(50*time.Millisecond) || c.UDPDatagramMaxAge > Duration(5*time.Second) {
		return errors.New("udp_datagram_max_age must be 50ms..5s")
	}
	if c.UDPDatagramMTU < 576 || c.UDPDatagramMTU > 1400 {
		return errors.New("udp_datagram_mtu must be 576..1400")
	}
	if c.UDPTransport != "tcp" && c.UDPTransport != "auto" {
		return errors.New("udp_transport must be tcp or auto")
	}
	if c.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Listen); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
	}
	if c.TunnelListen != "" {
		if _, _, err := net.SplitHostPort(c.TunnelListen); err != nil {
			return fmt.Errorf("tunnel_listen: %w", err)
		}
	}
	if c.Server != "" {
		if _, _, err := net.SplitHostPort(c.Server); err != nil {
			return fmt.Errorf("server: %w", err)
		}
	}

	switch c.Role {
	case "entry":
		if c.Listen == "" || c.TunnelListen == "" {
			return errors.New("entry requires listen and tunnel_listen")
		}
		if c.Server != "" {
			return errors.New("entry must not set server")
		}
		if len(c.Outbounds) != 0 || c.ApplicationOutbound != "" || c.TunnelOutbound != "" {
			return errors.New("entry must not set outbounds, application_outbound, or tunnel_outbound")
		}
	case "exit":
		if c.Server == "" {
			return errors.New("exit requires server")
		}
		if c.Listen != "" || c.TunnelListen != "" {
			return errors.New("exit must not set listen or tunnel_listen")
		}
		if strings.TrimSpace(c.ApplicationOutbound) == "" {
			return errors.New("exit requires application_outbound")
		}
		if strings.TrimSpace(c.TunnelOutbound) == "" {
			return errors.New("exit requires tunnel_outbound")
		}
		if err := validateOutboundsJSON(c.Outbounds); err != nil {
			return err
		}
	}
	return nil
}

type udpOverTCPOptions struct {
	Enabled bool `json:"enabled"`
	Version int  `json:"version"`
}

func validateOutboundsJSON(raw json.RawMessage) error {
	if len(raw) == 0 {
		return errors.New("exit requires outbounds")
	}
	var outbounds []json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&outbounds); err != nil {
		return fmt.Errorf("outbounds: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return fmt.Errorf("outbounds: %w", err)
	}
	if len(outbounds) == 0 {
		return errors.New("outbounds must not be empty")
	}
	tags := make(map[string]struct{}, len(outbounds))
	for index, rawOutbound := range outbounds {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(rawOutbound, &fields); err != nil {
			return fmt.Errorf("outbounds[%d]: %w", index, err)
		}
		var outboundType, tag string
		if rawType, found := fields["type"]; found {
			_ = json.Unmarshal(rawType, &outboundType)
		}
		if rawTag, found := fields["tag"]; found {
			_ = json.Unmarshal(rawTag, &tag)
		}
		if outboundType == "" {
			return fmt.Errorf("outbounds[%d].type is required", index)
		}
		if tag == "" {
			return fmt.Errorf("outbounds[%d].tag is required", index)
		}
		if _, found := tags[tag]; found {
			return fmt.Errorf("duplicate outbound tag %q", tag)
		}
		tags[tag] = struct{}{}
		rawUOT, found := fields["udp_over_tcp"]
		if !found {
			continue
		}
		if outboundType != "shadowsocks" && outboundType != "socks" {
			return fmt.Errorf(
				"outbounds[%d].udp_over_tcp is only supported on shadowsocks or socks outbounds",
				index,
			)
		}
		var options udpOverTCPOptions
		uotDecoder := json.NewDecoder(bytes.NewReader(rawUOT))
		uotDecoder.DisallowUnknownFields()
		if err := uotDecoder.Decode(&options); err != nil {
			return fmt.Errorf("outbounds[%d].udp_over_tcp: %w", index, err)
		}
		if err := ensureJSONEOF(uotDecoder); err != nil {
			return fmt.Errorf("outbounds[%d].udp_over_tcp: %w", index, err)
		}
		if !options.Enabled || options.Version != 2 {
			return fmt.Errorf(
				"outbounds[%d].udp_over_tcp must be {\"enabled\":true,\"version\":2}",
				index,
			)
		}
	}
	return nil
}

func parsePin(s string) ([32]byte, error) {
	var pin [32]byte
	decoded, err := hex.DecodeString(strings.ReplaceAll(strings.ReplaceAll(s, ":", ""), " ", ""))
	if err != nil || len(decoded) != sha256.Size {
		return pin, errors.New("expected 32-byte SHA-256 hex digest")
	}
	copy(pin[:], decoded)
	return pin, nil
}
