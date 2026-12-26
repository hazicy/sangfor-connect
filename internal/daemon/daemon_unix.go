//go:build !tun && (darwin || linux)

package daemon

import (
	"bufio"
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
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/configs"
	"golang.org/x/sys/unix"
)

const (
	agentLabel = "com.sconnect.background"
	envPrefix  = "SCONNECT_"
)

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

type workerConfig struct {
	Config   configs.Config
	Cwd, Dir string
}

type startupEvent struct {
	Prompt string
	Read   bool
	PID    int
}

func awaitReady(conn net.Conn, logPath string, cfg configs.Config) error {
	decoder := json.NewDecoder(conn)
	input := bufio.NewReader(os.Stdin)
	for {
		var event startupEvent
		if err := decoder.Decode(&event); err != nil {
			return fmt.Errorf("background startup failed (run \"sconnect logs\" or check %s): %w", logPath, err)
		}
		switch {
		case event.PID > 1:
			fmt.Printf("Proxy started in background (PID %d).\n", event.PID)
			if cfg.SocksBind != "" {
				fmt.Printf("  SOCKS5: %s\n", cfg.SocksBind)
			}
			if cfg.HTTPBind != "" {
				fmt.Printf("  HTTP:   %s\n", cfg.HTTPBind)
			}
			fmt.Printf("  Log:    %s\n", logPath)
			fmt.Println("Use \"sconnect status\", \"sconnect logs\", or \"sconnect stop\" to manage it.")
			return nil
		case event.Read:
			line, err := input.ReadString('\n')
			if err != nil {
				return err
			}
			if _, err = io.WriteString(conn, line); err != nil {
				return err
			}
		default:
			fmt.Fprint(os.Stderr, event.Prompt)
		}
	}
}

// Forward interactive authentication prompts only to the starting terminal.
type startupChannel struct {
	net.Conn
	events *json.Encoder
}

func (s *startupChannel) Write(b []byte) (int, error) {
	if err := s.events.Encode(startupEvent{Prompt: string(b)}); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (s *startupChannel) Read(b []byte) (int, error) {
	if err := s.events.Encode(startupEvent{Read: true}); err != nil {
		return 0, err
	}
	return s.Conn.Read(b)
}

var worker *backgroundWorker

type backgroundWorker struct {
	lock         *os.File
	startup      *startupChannel
	listener     *net.UnixListener
	tmp          string
	stop         chan struct{}
	done         chan struct{}
	result       string
	ready        atomic.Bool
	requests     sync.WaitGroup
	stopOnce     sync.Once
	stopped      chan struct{}
	status       string
	tunnelStatus func() string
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
	cfg := options.Config
	worker = &backgroundWorker{
		lock: lock, listener: listener, tmp: tmp,
		startup: &startupChannel{conn, json.NewEncoder(conn)},
		stop:    make(chan struct{}), done: make(chan struct{}), stopped: make(chan struct{}),
		status: fmt.Sprintf("PID %d, %s, SOCKS5 %s, HTTP %s", os.Getpid(), cfg.Protocol, cfg.SocksBind, cfg.HTTPBind),
	}
	go worker.serve()
	return cfg, nil
}

// Challenge returns the interactive challenge handler forwarded to the starting terminal.
func Challenge() authchallenge.Handler {
	if worker == nil {
		return nil
	}
	return authchallenge.NewCLIHandler(authchallenge.CLIOptions{Input: worker.startup, Output: worker.startup})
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
	_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
	if _, err = fmt.Fprintln(conn, action); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(conn, 64<<10))
	text := string(data)
	if err == nil && !strings.HasSuffix(text, "\n") {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return fmt.Errorf("background response unavailable, check background.log: %w", err)
	}
	if strings.HasPrefix(text, "error:") {
		return errors.New(strings.TrimSpace(text))
	}
	fmt.Print(text)
	return nil
}

func (w *backgroundWorker) serve() {
	defer close(w.stopped)
	for {
		conn, err := w.listener.Accept()
		if err != nil {
			return
		}
		w.requests.Add(1)
		go func() {
			defer w.requests.Done()
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			_ = conn.SetWriteDeadline(time.Now().Add(90 * time.Second))
			line, err := bufio.NewReader(io.LimitReader(conn, 32)).ReadString('\n')
			if err != nil {
				return
			}
			switch line {
			case "status\n":
				state := "starting"
				if w.ready.Load() {
					state = "running"
				}
				select {
				case <-w.stop:
					state = "stopping"
				default:
				}
				fmt.Fprintf(conn, "Background proxy is %s (%s).\n", state, w.status)
				if state == "running" && w.tunnelStatus != nil {
					if details := w.tunnelStatus(); details != "" {
						fmt.Fprintln(conn, details)
					}
				}
			case "stop\n":
				w.stopOnce.Do(func() { close(w.stop); w.startup.Close() })
				<-w.done
				fmt.Fprintln(conn, w.result)
			}
		}()
	}
}

// Stop returns a channel closed when the worker is asked to stop.
func Stop() <-chan struct{} {
	if worker == nil {
		return nil
	}
	return worker.stop
}

// NotifyReady informs the launcher that the background proxy is up.
func NotifyReady(status func() string) error {
	if worker == nil {
		return nil
	}
	defer worker.startup.Close()
	worker.tunnelStatus = status
	worker.ready.Store(true)
	return worker.startup.events.Encode(startupEvent{PID: os.Getpid()})
}

// Complete finishes the background worker lifecycle and reports result to any waiting stop caller.
func Complete(result string) {
	if worker == nil {
		return
	}
	w := worker
	w.listener.Close()
	<-w.stopped
	w.result = result
	close(w.done)
	w.requests.Wait()
	w.startup.Close()
	os.Remove(w.tmp)
	w.lock.Close()
}
