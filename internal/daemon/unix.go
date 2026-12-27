//go:build !tun && (darwin || linux)

package daemon

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/session"
	"golang.org/x/sys/unix"
)

const agentLabel = "com.sconnect.background"

// WorkerLauncher spawns the background worker process.
type WorkerLauncher func(exe, socket string, out *os.File, listener *net.UnixListener) error

func takeLock(dir, name string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// CheckStopped returns an error if a background proxy is already running or starting.
func CheckStopped(dir string) error {
	f, err := takeLock(dir, "background.lock")
	if errors.Is(err, unix.EWOULDBLOCK) {
		return errors.New("background proxy is already starting or running (run \"sconnect status\" or \"sconnect stop\")")
	}
	if err != nil {
		return err
	}
	return f.Close()
}

// launchd may retain a constraint for the previous executable at the same path.
// Store the binary identity in a comment so it never changes the job arguments.
func agentDigest(exe string) (string, error) {
	f, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("<!-- executable sha256: %x -->", h.Sum(nil)), nil
}

func signingFailure(state string) bool {
	return strings.Contains(state, "last exit reason = OS_REASON_CODESIGNING") && !strings.Contains(state, "state = running")
}

// LaunchAgent reuses a user agent and explicitly starts it with the startup socket as an argument.
// The job has no login trigger, KeepAlive policy, credentials or proxy settings.
func LaunchAgent(label string, args []string, logPath, agentDir string) error {
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	if err := os.MkdirAll(agentDir, 0755); err != nil {
		return err
	}
	digest, err := agentDigest(args[0])
	if err != nil {
		return fmt.Errorf("identify launch agent executable: %w", err)
	}
	var b strings.Builder
	escape := func(s string) { _ = xml.EscapeText(&b, []byte(s)) }
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + digest + `<plist version="1.0"><dict><key>Label</key><string>` + label + `</string><key>ProgramArguments</key><array>`)
	for _, arg := range args {
		b.WriteString("<string>")
		escape(arg)
		b.WriteString("</string>")
	}
	b.WriteString("</array>")
	for _, key := range []string{"StandardOutPath", "StandardErrorPath"} {
		b.WriteString("<key>" + key + "</key><string>")
		escape(logPath)
		b.WriteString("</string>")
	}
	b.WriteString("<key>RunAtLoad</key><false/><key>ThrottleInterval</key><integer>1</integer><key>KeepAlive</key><false/><key>ExitTimeOut</key><integer>90</integer></dict></plist>")
	path := filepath.Join(agentDir, label+".plist")
	target := domain + "/" + label
	existing, readErr := os.ReadFile(path)
	// The previous worker can release its lock shortly before exiting.
	// kickstart succeeds without starting a new process while that PID is alive.
	deadline := time.Now().Add(3 * time.Second)
	state, printErr := exec.Command("launchctl", "print", target).Output()
	for printErr == nil && strings.Contains(string(state), "state = running") {
		if time.Now().After(deadline) {
			return fmt.Errorf("previous %s worker is still exiting; retry sconnect start", label)
		}
		time.Sleep(50 * time.Millisecond)
		state, printErr = exec.Command("launchctl", "print", target).Output()
	}
	if readErr != nil || string(existing) != b.String() || printErr != nil || signingFailure(string(state)) {
		if err := registerAgent(domain, target, path, b.String()); err != nil {
			return err
		}
	}
	if out, err := exec.Command("launchctl", "kickstart", target).CombinedOutput(); err != nil {
		return fmt.Errorf("kickstart: %w: %s", err, out)
	}
	return nil
}

func registerAgent(domain, target, path, plist string) error {
	if exec.Command("launchctl", "print", target).Run() == nil {
		if out, err := exec.Command("launchctl", "bootout", target).CombinedOutput(); err != nil {
			return fmt.Errorf("bootout %s: %w: %s", target, err, out)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if exec.Command("launchctl", "print", target).Run() != nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	if err := session.WritePrivateFile(path, []byte(plist), nil, false); err != nil {
		return err
	}
	if out, err := exec.Command("launchctl", "bootstrap", domain, path).CombinedOutput(); err != nil {
		return fmt.Errorf("bootstrap %s: %w: %s", target, err, out)
	}
	return nil
}

// Launch starts the background proxy worker.
func Launch(dir string, cfg config.Config) error {
	if runtime.GOOS == "darwin" {
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		if err := exec.Command("launchctl", "print", domain).Run(); err == nil {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			return LaunchWorker(dir, cfg, agentLabel, func(exe, socket string, out *os.File, _ *net.UnixListener) error {
				return LaunchAgent(agentLabel, []string{exe, "_background", socket}, out.Name(), filepath.Join(home, "Library", "LaunchAgents"))
			})
		} else if _, ok := err.(*exec.ExitError); !ok {
			return err
		}
		fmt.Fprintln(os.Stderr, "launchd GUI domain unavailable, using detached worker")
	}
	return LaunchWorker(dir, cfg, "", func(exe, socket string, out *os.File, listener *net.UnixListener) error {
		return DetachWorker([]string{exe, "_background", socket}, out, listener)
	})
}

// Check launchd only on a slow handshake. Never inspect a detached worker's job.
func acceptWorker(listener *net.UnixListener, label string) (*net.UnixConn, error) {
	deadline := time.Now().Add(15 * time.Second)
	if label != "" {
		_ = listener.SetDeadline(time.Now().Add(500 * time.Millisecond))
		conn, err := listener.AcceptUnix()
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return conn, err
		}
		target := fmt.Sprintf("gui/%d/%s", os.Getuid(), label)
		state, err := exec.Command("launchctl", "print", target).Output()
		if err == nil && signingFailure(string(state)) {
			return nil, fmt.Errorf("macOS rejected %s (OS_REASON_CODESIGNING); verify the installed binary and retry sconnect start", label)
		}
	}
	_ = listener.SetDeadline(deadline)
	return listener.AcceptUnix()
}

// LaunchWorker coordinates locking, socket handoff, and startup readiness with a custom launcher.
func LaunchWorker(dir string, cfg config.Config, label string, launch WorkerLauncher) error {
	guard, err := takeLock(dir, "start.lock")
	if errors.Is(err, unix.EWOULDBLOCK) {
		return errors.New("another background start is in progress")
	}
	if err != nil {
		return err
	}
	defer guard.Close()
	if err = CheckStopped(dir); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	logPath := filepath.Join(dir, "background.log")
	out, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	// The start lock serializes cleanup of stale sockets in the private runtime directory.
	socket := filepath.Join(dir, "ready.sock")
	if runtime.GOOS != "darwin" || len(socket) >= len(unix.RawSockaddrUnix{}.Path) {
		// Long home paths cannot fit in sockaddr_un. Keep the fallback private.
		tmp, err := os.MkdirTemp("/tmp", "sconnect-start-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		socket = filepath.Join(tmp, "ready")
	} else if info, err := os.Lstat(socket); err == nil && info.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(socket); err != nil {
			return err
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := launch(exe, socket, out, listener); err != nil {
		return err
	}
	conn, err := acceptWorker(listener, label)
	if err != nil {
		return fmt.Errorf("worker did not start, check %s: %w", logPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	if err = json.NewEncoder(conn).Encode(workerConfig{cfg, cwd, dir}); err != nil {
		return err
	}
	return awaitReady(conn, logPath, cfg)
}

// DetachWorker spawns a detached child process stripped of SCONNECT_* env vars.
func DetachWorker(args []string, out *os.File, listener *net.UnixListener) error {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	for _, pair := range os.Environ() {
		if !strings.HasPrefix(pair, envPrefix) {
			cmd.Env = append(cmd.Env, pair)
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait(); listener.Close() }()
	return nil
}

// Initialize connects a spawned worker to its launcher socket and returns the received config.
func Initialize(args []string) (config.Config, error) {
	if len(args) != 1 {
		return config.Config{}, errors.New("invalid worker arguments")
	}
	conn, err := net.DialTimeout("unix", args[0], 5*time.Second)
	if err != nil {
		return config.Config{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	var options workerConfig
	if err = json.NewDecoder(conn).Decode(&options); err != nil {
		return config.Config{}, err
	}
	if err = os.Chdir(options.Cwd); err != nil {
		return config.Config{}, err
	}
	lock, err := takeLock(options.Dir, "background.lock")
	if err != nil {
		return config.Config{}, err
	}
	tmp, err := os.MkdirTemp("/tmp", "sconnect-worker-")
	if err != nil {
		return config.Config{}, err
	}
	path := filepath.Join(tmp, "control")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return config.Config{}, err
	}
	if err = lock.Truncate(0); err != nil {
		return config.Config{}, err
	}
	if _, err = lock.WriteString(path); err != nil {
		return config.Config{}, err
	}
	startBackgroundWorker(lock, conn, listener, options.Config, "", func() {
		_ = os.RemoveAll(tmp)
	})
	return options.Config, nil
}

// Control sends a status or stop command to the running background worker.
func Control(dir, action string) error {
	f, err := takeLock(dir, "background.lock")
	if err == nil {
		f.Close()
		return stopped(action)
	}
	if !errors.Is(err, unix.EWOULDBLOCK) {
		return err
	}
	path, err := os.ReadFile(filepath.Join(dir, "background.lock"))
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("unix", string(path), 2*time.Second)
	if err != nil {
		return fmt.Errorf("background service is starting or stopping: %w", err)
	}
	defer conn.Close()
	return sendControlRequest(conn, "", action)
}
