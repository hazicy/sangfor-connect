package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hazicy/sangfor-connect/client/atrust/auth"
	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/app"
)

func TestSessionRecovery(t *testing.T) {
	root := t.TempDir()
	t.Setenv("HOME", root)
	t.Setenv("XDG_CONFIG_HOME", root)
	t.Setenv("AppData", root)
	for _, key := range os.Environ() {
		if strings.HasPrefix(key, envPrefix) {
			k, _, _ := strings.Cut(key, "=")
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
	dir, err := app.SessionDirectory("atrust")
	if err != nil {
		t.Fatal(err)
	}
	var attempts, checks atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/passport/v1/public/authConfig":
			sid, err := r.Cookie("sid")
			want := "initial"
			if attempts.Load() > 0 {
				want = "rotated"
			}
			if err != nil || sid.Value != want {
				t.Error("wrong cookie during retry")
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "rotated", Path: "/"})
			fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"test"}}`)
		case "/passport/v1/user/logout":
			if attempts.Add(1) == 1 {
				w.WriteHeader(503)
				return
			}
			fmt.Fprint(w, `{"code":0}`)
		case "/passport/v1/user/onlineInfo":
			switch checks.Add(1) {
			case 1:
				fmt.Fprint(w, `{"code":0,"data":{"username":"user"}}`)
			case 2:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 3:
				fmt.Fprint(w, `{"code":75500002}`)
			default:
				t.Error("unexpected verification")
			}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	cfg := config.Default()
	cfg.Protocol = "atrust"
	cfg.Username = "user"
	data := auth.ClientAuthData{DeviceID: "device", Cookies: []auth.Cookie{{Host: strings.TrimPrefix(server.URL, "https://"), Scheme: "https", Name: "sid", Value: "initial"}}}
	cfg.ServerAddress, cfg.ServerPort, err = app.SessionGateway(cfg, data)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := app.OpenSession(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(data)
	if err = cache.Save(raw); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(cache.Path())
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("cache permissions")
		}
	}
	cfg.KeepSession = true
	if !cache.Finish(cfg) || attempts.Load() != 0 {
		t.Error("keep-session did not preserve session")
	}
	cfg.KeepSession = false
	if cache.Finish(cfg) || attempts.Load() != 1 {
		t.Fatal("expected automatic logout failure")
	}
	oldConf := conf
	defer func() { conf = oldConf }()
	for _, reason := range []string{"session still active", "verification unavailable"} {
		if initialize([]string{"-logout"}) == 0 {
			t.Fatalf("reported success: %s", reason)
		}
		b, err := os.ReadFile(cache.Path())
		var saved auth.ClientAuthData
		if err != nil || json.Unmarshal(b, &saved) != nil || len(saved.Cookies) != 1 || saved.Cookies[0].Value != "rotated" {
			t.Fatalf("missing retry credentials: %s", reason)
		}
	}
	if initialize([]string{"-logout"}) != 0 || attempts.Load() != 4 || checks.Load() != 3 {
		t.Fatal("standalone logout did not recover")
	}
	b, err := os.ReadFile(cache.Path())
	var cleared auth.ClientAuthData
	if err != nil || json.Unmarshal(b, &cleared) != nil || cleared.DeviceID != "device" || len(cleared.Cookies) != 0 {
		t.Error("bad cleanup")
	}
}

func TestSessionProfiles(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.ServerAddress = "vpn.example"
	cfg.Username = "one"
	path := app.ProfilePath(dir, cfg)
	cfg.Username = "two"
	if path == app.ProfilePath(dir, cfg) {
		t.Fatal("accounts share cache")
	}
	cfg.ClientDataFile = filepath.Join(dir, "custom.json")
	cache, err := app.OpenSession(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.Save([]byte(`{"device_id":"device"}`)); err != nil {
		t.Fatal(err)
	}
	if got, err := app.SavedSessionPath(dir, config.Default()); err != nil || got != cfg.ClientDataFile {
		t.Fatal("custom session lookup", got, err)
	}
	if err := os.WriteFile(cache.Path(), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cache.Save([]byte(`{"device_id":"new"}`)); err == nil {
		t.Error("overwrote changed session")
	}
}

func TestKeepSessionFlag(t *testing.T) {
	opts, _, err := loadStartupOptions([]string{"-protocol", "atrust", "-keep-session"}, func() []string { return nil })
	if err != nil || !opts.Config.KeepSession {
		t.Fatal("keep-session", err)
	}
}
