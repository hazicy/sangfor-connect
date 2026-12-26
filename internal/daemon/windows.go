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
	"syscall"
	"time"

	"github.com/hazicy/sangfor-connect/configs"
	"golang.org/x/sys/windows"
)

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
	epPath := filepath.Join(options.Dir, "control.json")
	epData, err := json.Marshal(controlEndpoint{Addr: listener.Addr().String(), Token: controlToken})
	if err != nil {
		listener.Close()
		lock.Close()
		conn.Close()
		return configs.Config{}, err
	}
	if err = os.WriteFile(epPath, epData, 0600); err != nil {
		listener.Close()
		lock.Close()
		conn.Close()
		return configs.Config{}, err
	}
	startBackgroundWorker(lock, conn, listener, options.Config, controlToken, func() {
		_ = os.Remove(epPath)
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
	return sendControlRequest(conn, ep.Token+" "+action)
}
