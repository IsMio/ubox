package tunnel

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateSingBoxConfig(t *testing.T) {
	t.Setenv("UBOX_TEST_TOKEN", "0123456789abcdef0123456789abcdef")
	base := Config{
		Role:     "exit",
		Server:   "entry.example:8443",
		TokenEnv: "UBOX_TEST_TOKEN",
		TLS: TLSConfig{
			CertFile:    "cert.pem",
			KeyFile:     "key.pem",
			PeerSPKIPin: strings.Repeat("00", 32),
		},
		SingBox: &SingBoxConfig{ConfigFile: "sing-box.json"},
	}

	if err := base.Validate(); err != nil {
		t.Fatalf("valid sing_box config rejected: %v", err)
	}

	tests := []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{
			name: "entry role",
			change: func(cfg *Config) {
				cfg.Role = "entry"
			},
			want: "only supported on the exit role",
		},
		{
			name: "empty file",
			change: func(cfg *Config) {
				cfg.SingBox.ConfigFile = " "
			},
			want: "config_file is required",
		},
		{
			name: "server dial SOCKS5 conflict",
			change: func(cfg *Config) {
				cfg.ServerDialSOCKS5 = "127.0.0.1:1080"
			},
			want: "cannot be combined",
		},
		{
			name: "application dial SOCKS5 conflict",
			change: func(cfg *Config) {
				cfg.DialSOCKS5 = "127.0.0.1:1080"
			},
			want: "cannot be combined",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := base
			singBox := *base.SingBox
			cfg.SingBox = &singBox
			test.change(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Validate() error = %v, want containing %q", err, test.want)
			}
		})
	}
}

func TestStartSingBoxRejectsInvalidConfig(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "invalid JSON",
			content: `{"outbounds":`,
			want:    "parse sing_box.config_file",
		},
		{
			name: "inbound defined",
			content: `{
				"inbounds": [{"type": "mixed", "tag": "embedded", "listen": "127.0.0.1", "listen_port": 1080}],
				"outbounds": [{"type": "direct", "tag": "direct"}],
				"route": {"final": "direct"}
			}`,
			want: "must not define inbounds",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sing-box.json")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{SingBox: &SingBoxConfig{ConfigFile: path}}
			_, err := startSingBox(cfg, logger)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("startSingBox() error = %v, want containing %q", err, test.want)
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		cfg := Config{
			SingBox: &SingBoxConfig{
				ConfigFile: filepath.Join(t.TempDir(), "missing.json"),
			},
		}
		_, err := startSingBox(cfg, logger)
		if err == nil || !strings.Contains(err.Error(), "read sing_box.config_file") {
			t.Fatalf("startSingBox() error = %v", err)
		}
	})
}

func TestSingBoxDirectRuntimeTCPAndUDP(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "sing-box.json")
	config := `{
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		ConnectTimeout: Duration(5 * time.Second),
		SingBox:        &SingBoxConfig{ConfigFile: configPath},
	}
	runtime, err := startSingBox(
		cfg,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := runtime.Close(); err != nil {
			t.Errorf("close sing-box: %v", err)
		}
	})

	t.Run("TCP", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			payload := make([]byte, 4)
			if _, readErr := io.ReadFull(conn, payload); readErr == nil {
				_, _ = conn.Write(payload)
			}
		}()

		port := uint16(listener.Addr().(*net.TCPAddr).Port)
		conn, err := runtime.dialTCP(
			context.Background(),
			target{Host: "127.0.0.1", Port: port},
		)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		payload := []byte("tcp!")
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, reply); err != nil {
			t.Fatal(err)
		}
		if string(reply) != string(payload) {
			t.Fatalf("TCP reply = %q, want %q", reply, payload)
		}
	})

	t.Run("UDP", func(t *testing.T) {
		server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		go func() {
			payload := make([]byte, 64)
			n, source, readErr := server.ReadFromUDP(payload)
			if readErr == nil {
				_, _ = server.WriteToUDP(payload[:n], source)
			}
		}()

		destination := target{
			Host: "127.0.0.1",
			Port: uint16(server.LocalAddr().(*net.UDPAddr).Port),
		}
		transport, err := newSingBoxUDPTransport(
			runtime,
			false,
			60*time.Second,
			&destination,
		)
		if err != nil {
			t.Fatal(err)
		}
		defer transport.Close()
		if err := transport.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		payload := []byte("udp!")
		if err := transport.Send(destination, payload); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 64)
		source, n, err := transport.Receive(reply)
		if err != nil {
			t.Fatal(err)
		}
		if source.Port != destination.Port || string(reply[:n]) != string(payload) {
			t.Fatalf(
				"UDP reply source = %s:%d payload = %q",
				source.Host,
				source.Port,
				reply[:n],
			)
		}
	})
}
