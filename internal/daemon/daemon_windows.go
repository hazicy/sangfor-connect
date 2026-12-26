//go:build !tun && windows

package daemon

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/configs"
	"golang.org/x/sys/windows"
)

const envPrefix = "SCONNECT_"

func randomToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func takeLock(dir, name string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	var ol windows.Overlapped
	err = windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		&ol,
	)
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func isLockBusy(err error) bool {
	return errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

// CheckStopped returns an error if a background proxy is already running or starting.
func CheckStopped(dir string) error {
	f, err := takeLock(dir, "background.lock")
	if isLockBusy(err) {
		return errors.New("background proxy is already starting or running (run \"sconnect status\" or \"sconnect stop\")")
	}
	if err != nil {
		return err
	}
	return f.Close()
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

type controlEndpoint struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
}

// Launch starts the background proxy worker on Windows.
func Launch(dir string, cfg configs.Config) error {
	guard, err := takeLock(dir, "start.lock")
	if isLockBusy(err) {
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

	token, err := randomToken()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()

	cmd := exec.Command(exe, "_background", listener.Addr().String(), token)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS | windows.CREATE_NO_WINDOW,
	}
	for _, pair := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(pair), envPrefix) {
			cmd.Env = append(cmd.Env, pair)
		}
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
		listener.Close()
	}()

	if tcpListener, ok := listener.(*net.TCPListener); ok {
		_ = tcpListener.SetDeadline(time.Now().Add(15 * time.Second))
	}
	conn, err := listener.Accept()
	if err != nil {
		return fmt.Errorf("worker did not start, check %s: %w", logPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))

	gotToken, err := bufio.NewReader(io.LimitReader(conn, 64)).ReadString('\n')
	if err != nil || strings.TrimSpace(gotToken) != token {
		return fmt.Errorf("worker handshake failed, check %s", logPath)
	}
	if err = json.NewEncoder(conn).Encode(workerConfig{cfg, cwd, dir}); err != nil {
		return err
	}
	return awaitReady(conn, logPath, cfg)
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
	listener     net.Listener
	token        string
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
	if len(args) != 2 {
		return configs.Config{}, errors.New("invalid worker arguments")
	}
	addr, token := args[0], args[1]
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return configs.Config{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	if _, err = fmt.Fprintln(conn, token); err != nil {
		conn.Close()
		return configs.Config{}, err
	}
	var options workerConfig
	if err = json.NewDecoder(conn).Decode(&options); err != nil {
		conn.Close()
		return configs.Config{}, err
	}
	if err = os.Chdir(options.Cwd); err != nil {
		conn.Close()
		return configs.Config{}, err
	}
	lock, err := takeLock(options.Dir, "background.lock")
	if err != nil {
		conn.Close()
		return configs.Config{}, err
	}
	controlToken, err := randomToken()
	if err != nil {
		lock.Close()
		conn.Close()
		return configs.Config{}, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		lock.Close()
		conn.Close()
		return configs.Config{}, err
	}
	epData, err := json.Marshal(controlEndpoint{Addr: listener.Addr().String(), Token: controlToken})
	if err != nil {
		listener.Close()
		lock.Close()
		conn.Close()
		return configs.Config{}, err
	}
	if err = os.WriteFile(filepath.Join(options.Dir, "control.json"), epData, 0600); err != nil {
		listener.Close()
		lock.Close()
		conn.Close()
		return configs.Config{}, err
	}
	cfg := options.Config
	worker = &backgroundWorker{
		lock:     lock,
		listener: listener,
		token:    controlToken,
		startup:  &startupChannel{conn, json.NewEncoder(conn)},
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		stopped:  make(chan struct{}),
		status:   fmt.Sprintf("PID %d, %s, SOCKS5 %s, HTTP %s", os.Getpid(), cfg.Protocol, cfg.SocksBind, cfg.HTTPBind),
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
	if !isLockBusy(err) {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "control.json"))
	if err != nil {
		return fmt.Errorf("background service is starting or stopping: %w", err)
	}
	var ep controlEndpoint
	if err := json.Unmarshal(raw, &ep); err != nil || ep.Addr == "" || ep.Token == "" {
		return errors.New("background service is starting or stopping")
	}
	conn, err := net.DialTimeout("tcp", ep.Addr, 2*time.Second)
	if err != nil {
		return fmt.Errorf("background service is starting or stopping: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
	if _, err = fmt.Fprintf(conn, "%s %s\n", ep.Token, action); err != nil {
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
			line, err := bufio.NewReader(io.LimitReader(conn, 128)).ReadString('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(line)
			if len(fields) != 2 || fields[0] != w.token {
				return
			}
			switch fields[1] {
			case "status":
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
			case "stop":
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
	w.lock.Close()
}
