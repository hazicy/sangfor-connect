//go:build !tun

package cli

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazicy/sangfor-connect/internal/config"
)

func TestQuickStartSelection(t *testing.T) {
	if !interactiveStartup(true, nil) || interactiveStartup(false, nil) || interactiveStartup(true, []string{"SCONNECT_CONFIG=x"}) {
		t.Fatal("wrong startup mode")
	}
}

func TestReadSetup(t *testing.T) {
	for _, tt := range []struct {
		input, protocol, bind string
		save                  bool
	}{
		{"\nvpn.example.com:8443\n\nuser\n\n\n", "atrust", "127.0.0.1:1080", false},
		{"2\nvpn.example.com:8443\nuser\ny\n2\n", "easyconnect", "0.0.0.0:1080", true},
		{"2\nvpn.example.com:8443\nuser\nn\n3\n::1\n", "easyconnect", "[::1]:1080", false},
	} {
		var out bytes.Buffer
		cfg, save, err := readSetup(strings.NewReader(tt.input), &out, func() (string, error) { return "secret", nil })
		if err != nil || cfg.Protocol != tt.protocol || cfg.ServerPort != 8443 || cfg.Username != "user" || cfg.SocksBind != tt.bind || save != tt.save || strings.Contains(out.String(), "secret") {
			t.Fatalf("setup %q: %v", tt.input, err)
		}
		for _, prompt := range []string{"选择协议 [1]：", "用户名：", "明文保存", "选择范围 [1]：", "无需认证"} {
			if !strings.Contains(out.String(), prompt) {
				t.Errorf("missing prompt %q", prompt)
			}
		}
		if strings.Contains(out.String(), "\x1b[") {
			t.Fatal("unexpected terminal escape in redirected setup")
		}
		p := profileFromConfig(cfg)
		if save {
			p.Password = cfg.Password
		}
		path := filepath.Join(t.TempDir(), "profile.json")
		if err := writeProfile(path, p, true); err != nil {
			t.Fatal(err)
		}
		if writeProfile(path, p, true) == nil {
			t.Fatal("overwrote profile")
		}
		restored := config.Default()
		if err := applyProfile(path, &restored); err != nil || restored.SocksBind != "127.0.0.1:1080" || (restored.Password != "") != save {
			t.Fatal("profile restore failed", err)
		}
	}
	for _, input := range []string{"", "2\n:443\n", "1\nvpn.example.com:70000\n", "2\nhttps://vpn.example.com\n"} {
		if _, _, err := readSetup(strings.NewReader(input), io.Discard, func() (string, error) { t.Fatal("unexpected password prompt"); return "", nil }); err == nil {
			t.Fatal(input)
		}
	}
}

func TestLANOptions(t *testing.T) {
	file := writeConfig(t, "socks_bind='127.0.0.1:8080'\nhttp_bind=''\n")
	for _, tt := range []struct{ args, socks, http string }{
		{"--lan", "0.0.0.0:1080", "0.0.0.0:1081"},
		{"--lan --socks-port 2080 --http-port 2081", "0.0.0.0:2080", "0.0.0.0:2081"},
		{"--lan --http-bind=127.0.0.1:9090", "0.0.0.0:1080", "127.0.0.1:9090"},
		{"--http-port 9080", "127.0.0.1:1080", "127.0.0.1:9080"},
	} {
		for _, action := range []string{"", "start"} {
			opts, _, err := loadCommandOptions(strings.Fields(tt.args), func() []string { return nil }, action)
			if err != nil || opts.Config.SocksBind != tt.socks || opts.Config.HTTPBind != tt.http {
				t.Errorf("%s %s: %v %s %s", action, tt.args, err, opts.Config.SocksBind, opts.Config.HTTPBind)
			}
		}
	}
	opts, _, err := loadStartupOptions([]string{"--lan", "--config", file}, func() []string { return nil })
	if err != nil || opts.Config.SocksBind != "0.0.0.0:8080" || opts.Config.HTTPBind != "" {
		t.Fatal("unexpected file overrides", err)
	}
	for _, arg := range []string{"--http-port=0", "--socks-port=65536"} {
		if _, _, err := loadStartupOptions([]string{arg}, func() []string { return nil }); err == nil {
			t.Fatal(arg)
		}
	}
}

func TestDockerEnvStartup(t *testing.T) {
	opts, _, err := loadStartupOptions(nil, func() []string {
		return []string{"SCONNECT_PROTOCOL=atrust", "SCONNECT_SERVER_ADDRESS=vpn.example.com", "SCONNECT_SERVER_PORT=8443", "SCONNECT_USERNAME=user", "SCONNECT_PASSWORD=secret", "SCONNECT_SOCKS_BIND=:1080", "SCONNECT_HTTP_BIND=:1081"}
	})
	cfg := opts.Config
	if err != nil || cfg.Protocol != "atrust" || cfg.ServerAddress != "vpn.example.com" || cfg.ServerPort != 8443 || cfg.SocksBind != ":1080" || cfg.HTTPBind != ":1081" || cfg.Password != "secret" || cfg.Username != "user" {
		t.Fatal("invalid container environment", err)
	}
}

func TestSetupRetriesOnlyInvalidField(t *testing.T) {
	input := "bad\n2\nbad:70000\nvpn.example.com:8443\n\nAlice\nmaybe\nn\n4\n3\ninvalid\n192.0.2.10\n"
	calls := 0
	cfg, save, err := readSetup(strings.NewReader(input), io.Discard, func() (string, error) { calls++; return "secret", nil })
	if err != nil || save || calls != 1 || cfg.Protocol != "easyconnect" || cfg.Username != "Alice" || cfg.ServerPort != 8443 || cfg.HTTPBind != "192.0.2.10:1081" {
		t.Fatalf("setup retry failed: %v, password prompts %d", err, calls)
	}
}

func TestConnectRequiresGatewayAndCredentials(t *testing.T) {
	for _, protocol := range []string{"atrust", "easyconnect"} {
		cfg := config.Default()
		cfg.Protocol = protocol
		cfg.ClientDataFile = filepath.Join(t.TempDir(), "missing")
		if err := validateConnectConfig(cfg); err == nil || !strings.Contains(err.Error(), "SCONNECT_SERVER_ADDRESS") {
			t.Fatalf("missing gateway: %v", err)
		}
		cfg.ServerAddress = "vpn.example.com"
		cfg.Username = "alice"
		if err := validateConnectConfig(cfg); err == nil {
			t.Fatal("missing password accepted", protocol)
		}
		cfg.Password = "secret"
		if err := validateConnectConfig(cfg); err != nil {
			t.Fatal(err)
		}
	}
}
