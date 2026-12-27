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

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/internal/app"
	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/daemon"
	"github.com/hazicy/sangfor-connect/internal/diagnostics"
	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/hazicy/sangfor-connect/internal/terminal"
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

func initializeCommand(args []string) int {
	if len(args) == 0 && interactiveStartup(term.IsTerminal(int(os.Stdin.Fd())), os.Environ()) {
		if err := quickStart(); err != nil {
			printError(err)
			return 1
		}
		return 0
	}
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
			printError(err)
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
			printError(err)
			return 1
		}
		conf = cfg
		return -1
	}
	if err := runCommand(action, args); err != nil {
		if errors.Is(err, diagnostics.ErrFailed) {
			return 1
		}
		if errors.Is(err, pflag.ErrHelp) {
			return 0
		}
		printError(err)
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
	case "stop", "status", "logs", "doctor":
		if action == "status" && len(args) == 1 && args[0] == "--json" {
			return daemon.Control(dir, "status-json")
		}
		if len(args) != 0 {
			return fmt.Errorf("用法：sconnect %s", action)
		}
		if action == "logs" {
			return printBackgroundLog(filepath.Join(dir, "background.log"))
		}
		err := daemon.Control(dir, action)
		if action == "doctor" && errors.Is(err, daemon.ErrStopped) {
			return doctorStopped()
		}
		return err
	case "start", "configure":
	default:
		return fmt.Errorf("未知命令 %q，请运行 sconnect --help 查看用法", action)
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
		return fmt.Errorf("%s 的参数无效", action)
	}
	cfg := opts.Config
	path, err := profileFilePath()
	if err != nil {
		return err
	}
	if action == "configure" {
		if cfg.Username == "" && cfg.ServerAddress != "" && term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprint(os.Stderr, terminal.Prompt.Text(os.Stderr, "用户名："))
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if err != nil {
				return err
			}
			cfg.Username = strings.TrimSpace(line)
		}
		if cfg.ServerAddress == "" || cfg.Username == "" {
			return errors.New("请用 --server 指定网关，用 --username 指定用户名")
		}
		profile := profileFromConfig(cfg)
		save, _ := flags.GetBool("save-password")
		if save && flags.Changed("password") {
			return errors.New("--save-password 和 --password 只能选择一个")
		}
		if save {
			profile.Password, err = authchallenge.PromptPassword()
			if err != nil {
				return err
			}
		} else if flags.Changed("password") {
			profile.Password = cfg.Password
		}
		if err = writeProfile(path, profile, false); err != nil {
			return err
		}
		fmt.Println(terminal.Success.Text(os.Stdout, "配置已保存：") + path)
		passwordStatus := "未保存"
		if profile.Password != "" {
			passwordStatus = terminal.Warning.Text(os.Stdout, "已明文保存")
		}
		fmt.Printf("  协议    %s\n  网关    %s:%d\n  用户名  %s\n  密码    %s\n", profile.Protocol, profile.Server, profile.Port, profile.Username, passwordStatus)
		fmt.Println("运行 sconnect start 在后台连接。")
		return nil
	}
	if cfg.ServerAddress == "" {
		if cfg.Username != "" || flags.Changed("port") || flags.Changed("protocol") || flags.Changed("login-domain") || flags.Changed("auth-type") {
			return errors.New("请用 --server 指定网关，或运行 sconnect configure 更新配置")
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
	return launchProxy(dir, cfg)
}

func launchProxy(dir string, cfg config.Config) error {
	var err error
	if cfg.Password == "" && cfg.Username != "" && cfg.TwfID == "" && cfg.SID == "" && ((cfg.AuthType == "" && cfg.Phone == "") || cfg.AuthType == "auth/psw") && !app.HasRecoverableATrustSession(cfg) {
		cfg.Password, err = authchallenge.PromptPassword()
		if err != nil {
			return err
		}
	}
	if err := validateConnectConfig(cfg); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "正在通过 %s 连接 %s:%d…\n", cfg.Protocol, cfg.ServerAddress, cfg.ServerPort)
	if err := daemon.Launch(dir, cfg); err != nil {
		return err
	}
	printProxyAddresses(os.Stderr, cfg)
	return nil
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

var errNoProfile = errors.New("未找到配置。请在终端运行 sconnect 完成首次配置，或指定 --server 或 --config")

func applyProfile(path string, cfg *config.Config) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return errNoProfile
	}
	if err != nil {
		return err
	}
	var p savedProfile
	if err = json.Unmarshal(b, &p); err != nil {
		return err
	}
	if p.Server == "" || p.Username == "" {
		return errors.New("配置不完整，请重新运行 sconnect configure")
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
		fmt.Println("暂无后台日志。运行 sconnect start 启动代理。")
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
