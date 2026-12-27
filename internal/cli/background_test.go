//go:build !tun && (darwin || linux)

package cli

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hazicy/sangfor-connect/internal/app"
	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/daemon"
	"github.com/hazicy/sangfor-connect/internal/diagnostics"
)

// This helper is re-executed in a separate session, without making VPN calls.
func TestWorkerProcess(t *testing.T) {
	n := len(os.Args)
	if n < 3 || os.Args[n-2] != "_background" {
		return
	}
	cfg, err := daemon.Initialize(os.Args[n-1:])
	if err != nil {
		t.Fatal(err)
	}
	conf = cfg
	if conf.ServerAddress != "gateway.example" || conf.Password != "only-through-socket" || os.Getenv("SCONNECT_PASSWORD") != "" {
		t.Fatal("worker configuration")
	}
	if err := daemon.NotifyReady(func(s *diagnostics.Snapshot, doctor bool) {
		s.Tunnel = "idle"
		if doctor {
			s.Add("test", "OK", "active")
		}
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-daemon.Stop():
		cache, err := app.OpenSession(t.TempDir(), conf)
		if err != nil {
			t.Fatal(err)
		}
		_ = cache.Save([]byte("{}"))
		daemon.Complete(cache.StopResult(conf, !conf.DebugDump))
	case <-time.After(10 * time.Second):
		t.Fatal("worker stop timed out")
	}
}

func TestBackgroundLifecycle(t *testing.T) {
	testLifecycle(t, false)
}

// Exit before the parent completes the handshake to verify worker independence.
func TestAgentLauncher(t *testing.T) {
	n := len(os.Args)
	if n < 6 || os.Args[n-4] != "--" {
		t.Skip("launcher subprocess only")
	}
	label, socket, dir := os.Args[n-3], os.Args[n-2], os.Args[n-1]
	args := []string{os.Args[0], "-test.run=^TestWorkerProcess$", "--", "_background", socket}
	if err := daemon.LaunchAgent(label, args, filepath.Join(dir, "background.log"), dir); err != nil {
		t.Fatal(err)
	}
}

func TestLaunchdLifecycle(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("TEST_ZJU_LAUNCHD") != "1" {
		t.Skip("requires a macOS GUI launchd domain")
	}
	testLifecycle(t, true)
}

func testLifecycle(t *testing.T, launchd bool) {
	t.Setenv("SCONNECT_PASSWORD", "do-not-inherit")
	dir, err := os.MkdirTemp("/tmp", "sconnect-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	label := fmt.Sprintf("com.sconnect.background.test.%d", os.Getpid())
	if launchd {
		t.Cleanup(func() { _ = exec.Command("launchctl", "bootout", fmt.Sprintf("gui/%d/%s", os.Getuid(), label)).Run() })
	}
	// Reuse the same registered agent after the launcher exits.
	for _, fail := range []bool{false, true} {
		cfg := config.Default()
		cfg.ServerAddress = "gateway.example"
		cfg.Protocol = "atrust"
		cfg.Password = "only-through-socket"
		cfg.DebugDump = fail
		launch := func(exe, socket string, out *os.File, listener *net.UnixListener) error {
			args := []string{exe, "-test.run=^TestWorkerProcess$", "--", "_background", socket}
			if !launchd {
				return daemon.DetachWorker(args, out, listener)
			}
			cmd := exec.Command(exe, "-test.run=^TestAgentLauncher$", "--", label, socket, dir)
			if output, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("%w: %s", err, output)
			}
			return nil
		}
		agent := ""
		if launchd {
			agent = label
		}
		if err := daemon.LaunchWorker(dir, cfg, agent, launch); err != nil {
			b, _ := os.ReadFile(filepath.Join(dir, "background.log"))
			t.Fatalf("launch: %v %s", err, b)
		}
		if err := daemon.CheckStopped(dir); err == nil {
			t.Fatal("duplicate start permitted")
		}
		if err := daemon.Control(dir, "status"); err != nil {
			t.Fatal(err)
		}
		for _, action := range []string{"status-json", "doctor"} {
			if err := daemon.Control(dir, action); err != nil {
				t.Fatal(err)
			}
		}
		err := daemon.Control(dir, "stop")
		if (err != nil) != fail || (fail && !strings.Contains(err.Error(), "unconfirmed")) {
			t.Fatalf("stop: %v", err)
		}
		deadline := time.Now().Add(time.Second)
		for daemon.CheckStopped(dir) != nil && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond * 10)
		}
		if err := daemon.CheckStopped(dir); err != nil {
			t.Fatal(err)
		}
		if err := daemon.Control(dir, "stop"); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, "background.log"))
		if err != nil || strings.Contains(string(b), cfg.Password) {
			t.Error("unexpected log content")
		}
	}
}

func TestBackgroundProfile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	for _, s := range os.Environ() {
		if strings.HasPrefix(s, envPrefix) {
			k, _, _ := strings.Cut(s, "=")
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
	t.Setenv("SCONNECT_PASSWORD", "not-saved")
	args := []string{"-protocol", "atrust", "-server", "gateway.example", "-username", "alice", "-login-domain", "example", "-auth-type", "auth/psw"}
	if err := runCommand("configure", args); err != nil {
		t.Fatal(err)
	}
	path, err := profileFilePath()
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("expected private profile", err)
	}
	cfg := config.Default()
	if err := applyProfile(path, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Protocol != "atrust" || cfg.Password != "" || cfg.Username != "alice" || cfg.ServerAddress != "gateway.example" || cfg.LoginDomain != "example" || cfg.AuthType != "auth/psw" {
		t.Error("incorrect profile")
	}
	if err := runCommand("configure", []string{"-username", "x"}); err == nil {
		t.Fatal("missing server accepted")
	}
	opt, _, err := loadCommandOptions(nil, func() []string { return nil }, "start")
	if err != nil || opt.Config.SocksBind != "127.0.0.1:1080" || opt.Config.HTTPBind != "127.0.0.1:1081" {
		t.Error("background bind defaults", err)
	}
}
