//go:build !tun && (darwin || linux)

package daemon

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/hazicy/sangfor-connect/configs"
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

// LaunchAgent reuses a user agent and explicitly starts it with the startup socket as an argument.
// The job has no login trigger, KeepAlive policy, credentials or proxy settings.
func LaunchAgent(label string, args []string, logPath, agentDir string) error {
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	if err := os.MkdirAll(agentDir, 0755); err != nil {
		return err
	}
	var b strings.Builder
	escape := func(s string) { _ = xml.EscapeText(&b, []byte(s)) }
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>` + label + `</string><key>ProgramArguments</key><array>`)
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
	existing, err := os.ReadFile(path)
	if err != nil || string(existing) != b.String() || exec.Command("launchctl", "print", target).Run() != nil {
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
	if err := os.WriteFile(path, []byte(plist), 0600); err != nil {
		return err
	}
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
	if out, err := exec.Command("launchctl", "bootstrap", domain, path).CombinedOutput(); err != nil {
		return fmt.Errorf("bootstrap %s: %w: %s", target, err, out)
	}
	return nil
}

// Launch starts the background proxy worker.
func Launch(dir string, cfg configs.Config) error {
	return LaunchWorker(dir, cfg, func(exe, socket string, out *os.File, listener *net.UnixListener) error {
		args := []string{exe, "_background", socket}
		if runtime.GOOS == "darwin" {
			domain := fmt.Sprintf("gui/%d", os.Getuid())
			if err := exec.Command("launchctl", "print", domain).Run(); err == nil {
				home, err := os.UserHomeDir()
				if err != nil {
					return err
				}
				return LaunchAgent(agentLabel, args, out.Name(), filepath.Join(home, "Library", "LaunchAgents"))
			} else if _, ok := err.(*exec.ExitError); !ok {
				return err
			}
			fmt.Fprintln(os.Stderr, "launchd GUI domain unavailable, using detached worker")
		}
		return DetachWorker(args, out, listener)
	})
}

// LaunchWorker coordinates locking, socket handoff, and startup readiness with a custom launcher.
func LaunchWorker(dir string, cfg configs.Config, launch WorkerLauncher) error {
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
	_ = listener.SetDeadline(time.Now().Add(15 * time.Second))
	conn, err := listener.AcceptUnix()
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
func Initialize(args []string) (configs.Config, error) {
	if len(args) != 1 {
		return configs.Config{}, errors.New("invalid worker arguments")
	}
	conn, err := net.DialTimeout("unix", args[0], 5*time.Second)
	if err != nil {
		return configs.Config{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	var options workerConfig
	if err = json.NewDecoder(conn).Decode(&options); err != nil {
		return configs.Config{}, err
	}
	if err = os.Chdir(options.Cwd); err != nil {
		return configs.Config{}, err
	}
	lock, err := takeLock(options.Dir, "background.lock")
	if err != nil {
		return configs.Config{}, err
	}
	tmp, err := os.MkdirTemp("/tmp", "sconnect-worker-")
	if err != nil {
		return configs.Config{}, err
	}
	path := filepath.Join(tmp, "control")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return configs.Config{}, err
	}
	if err = lock.Truncate(0); err != nil {
		return configs.Config{}, err
	}
	if _, err = lock.WriteString(path); err != nil {
		return configs.Config{}, err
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
		fmt.Println("Background proxy is not running. Run \"sconnect start\" to start it.")
		return nil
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
	return sendControlRequest(conn, action)
}
