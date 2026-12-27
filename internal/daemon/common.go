//go:build !tun && (darwin || linux || windows)

package daemon

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/internal/config"
)

const envPrefix = "SCONNECT_"

type workerConfig struct {
	Config   config.Config
	Cwd, Dir string
}

type startupEvent struct {
	Prompt   string
	Password bool
	Read     bool
	PID      int
}

func awaitReady(conn net.Conn, logPath string, cfg config.Config) error {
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
		case event.Password:
			password, err := authchallenge.PromptPassword()
			if err != nil {
				return err
			}
			if err = json.NewEncoder(conn).Encode(password); err != nil {
				return err
			}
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
	listener     net.Listener
	token        string
	cleanup      func()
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

func startBackgroundWorker(lock *os.File, conn net.Conn, listener net.Listener, cfg config.Config, token string, cleanup func()) {
	worker = &backgroundWorker{
		lock:     lock,
		listener: listener,
		token:    token,
		cleanup:  cleanup,
		startup:  &startupChannel{conn, json.NewEncoder(conn)},
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		stopped:  make(chan struct{}),
		status:   fmt.Sprintf("PID %d, %s, SOCKS5 %s, HTTP %s", os.Getpid(), cfg.Protocol, cfg.SocksBind, cfg.HTTPBind),
	}
	go worker.serve()
}

func sendControlRequest(conn net.Conn, request string) error {
	_ = conn.SetDeadline(time.Now().Add(90 * time.Second))
	if _, err := fmt.Fprintln(conn, request); err != nil {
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
			var action string
			if w.token != "" {
				if len(fields) != 2 || fields[0] != w.token {
					return
				}
				action = fields[1]
			} else {
				if len(fields) != 1 {
					return
				}
				action = fields[0]
			}
			switch action {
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

type startupChallenges struct {
	authchallenge.Handler
	channel *startupChannel
}

func (c startupChallenges) PromptPassword() (string, error) {
	if err := c.channel.events.Encode(startupEvent{Password: true}); err != nil {
		return "", err
	}
	var password string
	err := json.NewDecoder(c.channel.Conn).Decode(&password)
	return password, err
}

// Challenge returns the interactive challenge handler forwarded to the starting terminal.
func Challenge() authchallenge.Handler {
	if worker == nil {
		return nil
	}
	return startupChallenges{authchallenge.NewCLIHandler(authchallenge.CLIOptions{Input: worker.startup, Output: worker.startup}), worker.startup}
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
	if w.cleanup != nil {
		w.cleanup()
	}
	w.lock.Close()
}
