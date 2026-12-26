//go:build !tun

package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/app"
	"github.com/hazicy/sangfor-connect/internal/daemon"
	"github.com/hazicy/sangfor-connect/internal/session"
	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/spf13/pflag"
	"golang.org/x/term"
)

type savedProfile struct {
	Protocol string `json:"protocol"`
	Server   string `json:"server"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Domain   string `json:"login_domain"`
	AuthType string `json:"auth_type,omitempty"`
	Password string `json:"password,omitempty"`
}

func runtimeDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "sconnect", "runtime")
	return dir, os.MkdirAll(dir, 0700)
}

func profileFilePath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "sconnect")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "profile.json"), nil
}

func promptPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("a terminal is required for the VPN password (or set SCONNECT_PASSWORD)")
	}
	fmt.Fprint(os.Stderr, "VPN password: ")
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", errors.New("empty VPN password")
	}
	return string(b), nil
}

func initializeCommand(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return initialize(args)
	}
	action, args := args[0], args[1:]
	if action == "logout" {
		dir, err := runtimeDir()
		if err == nil {
			err = daemon.CheckStopped(dir)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		logoutArgs := append([]string{"-logout"}, args...)
		if !hasProtocolArg(args) {
			if pPath, err := profileFilePath(); err == nil {
				if proto := savedProfileProtocol(pPath); proto != "" {
					logoutArgs = append([]string{"-logout", "-protocol", proto}, args...)
				}
			}
		}
		return initialize(logoutArgs)
	}
	if action == "_background" {
		cfg, err := daemon.Initialize(args)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		conf = cfg
		return -1
	}
	if err := runCommand(action, args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func runCommand(action string, args []string) error {
	dir, err := runtimeDir()
	if err != nil {
		return err
	}
	switch action {
	case "stop", "status", "logs":
		if len(args) != 0 {
			return fmt.Errorf("usage: sconnect %s", action)
		}
		if action == "logs" {
			return printBackgroundLog(filepath.Join(dir, "background.log"))
		}
		return daemon.Control(dir, action)
	case "start", "configure":
	default:
		return fmt.Errorf("unknown command %q (run \"sconnect --help\" to see available commands)", action)
	}
	opts, flags, err := loadCommandOptions(args, os.Environ, action)
	if err != nil {
		return err
	}
	if opts.ShowVersion {
		fmt.Println("sconnect " + sconnectVersionString())
		return nil
	}
	if flags.NArg() != 0 || opts.Logout || opts.AuthInfo || opts.TrustDevice || opts.UntrustDevice {
		return fmt.Errorf("invalid options for %s", action)
	}
	cfg := opts.Config
	path, err := profileFilePath()
	if err != nil {
		return err
	}
	if action == "configure" {
		if cfg.Username == "" && cfg.ServerAddress != "" && term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprint(os.Stderr, "VPN username: ")
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil {
				return err
			}
			cfg.Username = strings.TrimSpace(line)
		}
		if cfg.ServerAddress == "" || cfg.Username == "" {
			return errors.New("configure requires --server and --username")
		}
		profile := savedProfile{Protocol: cfg.Protocol, Server: cfg.ServerAddress, Port: cfg.ServerPort, Username: cfg.Username, Domain: cfg.LoginDomain, AuthType: cfg.AuthType}
		save, _ := flags.GetBool("save-password")
		if save && flags.Changed("password") {
			return errors.New("choose either --save-password or --password")
		}
		if save {
			profile.Password, err = promptPassword()
			if err != nil {
				return err
			}
		} else if flags.Changed("password") {
			profile.Password = cfg.Password
		}
		b, err := json.Marshal(profile)
		if err != nil {
			return err
		}
		if err = session.WritePrivateFile(path, b, nil, false); err != nil {
			return err
		}
		fmt.Printf("Saved VPN profile to %s\n", path)
		fmt.Printf("  Protocol: %s\n  Server:   %s:%d\n  Username: %s\n  Password: %t\n", profile.Protocol, profile.Server, profile.Port, profile.Username, profile.Password != "")
		fmt.Println("Next: run \"sconnect start\" to connect in the background.")
		return nil
	}
	if cfg.ServerAddress == "" {
		if cfg.Username != "" || flags.Changed("port") || flags.Changed("protocol") || flags.Changed("login-domain") || flags.Changed("auth-type") {
			return errors.New("supply --server for a different connection, or use configure")
		}
		if err := applyProfile(path, &cfg); err != nil {
			return err
		}
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if err := daemon.CheckStopped(dir); err != nil {
		return err
	}
	if cfg.Password == "" && cfg.Username != "" && cfg.TwfID == "" && cfg.SID == "" && (cfg.AuthType == "" || cfg.AuthType == "auth/psw") && !app.HasRecoverableATrustSession(cfg) {
		cfg.Password, err = promptPassword()
		if err != nil {
			return err
		}
	}
	if err := validateConnectConfig(cfg); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Starting background proxy (%s -> %s:%d)...\n", cfg.Protocol, cfg.ServerAddress, cfg.ServerPort)
	return daemon.Launch(dir, cfg)
}

func hasProtocolArg(args []string) bool {
	for _, arg := range args {
		if arg == "-protocol" || arg == "--protocol" || strings.HasPrefix(arg, "-protocol=") || strings.HasPrefix(arg, "--protocol=") {
			return true
		}
	}
	return false
}

func savedProfileProtocol(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var p savedProfile
	if err := json.Unmarshal(b, &p); err != nil {
		return ""
	}
	return p.Protocol
}

func applyProfile(path string, cfg *config.Config) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return errors.New("no saved VPN profile found; run \"sconnect configure --server <host> --username <user>\" first, or pass --server / --config")
	}
	if err != nil {
		return err
	}
	var p savedProfile
	if err = json.Unmarshal(b, &p); err != nil {
		return err
	}
	if p.Server == "" || p.Username == "" {
		return errors.New("incomplete VPN profile, run configure again")
	}
	cfg.Protocol, cfg.ServerAddress, cfg.ServerPort, cfg.Username, cfg.LoginDomain, cfg.AuthType = p.Protocol, p.Server, p.Port, p.Username, p.Domain, p.AuthType
	if cfg.Password == "" {
		cfg.Password = p.Password
	}
	return nil
}

func printBackgroundLog(path string) error {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		fmt.Println("No background log yet. Run \"sconnect start\" to start the proxy.")
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if _, err = f.Seek(max(0, info.Size()-65536), io.SeekStart); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, 65536))
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	recent := lines[max(0, len(lines)-100):]
	for i, line := range recent {
		recent[i] = log.ColorizeLine(os.Stdout, line)
	}
	fmt.Println(strings.Join(recent, "\n"))
	return nil
}
