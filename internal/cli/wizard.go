//go:build !tun

package cli

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/daemon"
	"github.com/hazicy/sangfor-connect/internal/session"
)

func interactiveStartup(tty bool, env []string) bool {
	for _, v := range env {
		if strings.HasPrefix(v, envPrefix) {
			return false
		}
	}
	return tty
}

func quickStart() error {
	path, err := profileFilePath()
	if err != nil {
		return err
	}
	if _, err = os.Stat(path); err == nil {
		return runCommand("start", nil)
	} else if !os.IsNotExist(err) {
		return err
	}
	dir, err := runtimeDir()
	if err != nil {
		return err
	}
	if err = daemon.CheckStopped(dir); err != nil {
		return err
	}
	cfg, save, err := readSetup(os.Stdin, os.Stderr, authchallenge.PromptPassword)
	if err != nil {
		return err
	}
	zjuServerWorkaround(&cfg)
	if err = validateConfig(cfg); err != nil {
		return err
	}
	if err = launchProxy(dir, cfg); err != nil {
		return err
	}
	profile := profileFromConfig(cfg)
	if save {
		profile.Password = cfg.Password
	}
	if err = writeProfile(path, profile, true); err != nil {
		return fmt.Errorf("proxy started, but could not save profile: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Profile saved. Run sconnect stop to disconnect or sconnect start to reconnect.")
	return nil
}

func profileFromConfig(cfg config.Config) savedProfile {
	return savedProfile{Protocol: cfg.Protocol, Server: cfg.ServerAddress, Port: cfg.ServerPort, Username: cfg.Username, Domain: cfg.LoginDomain, AuthType: cfg.AuthType}
}

func writeProfile(path string, profile savedProfile, createOnly bool) error {
	b, err := json.Marshal(profile)
	if err != nil {
		return err
	}
	return session.WritePrivateFile(path, b, nil, createOnly)
}

func readSetup(in io.Reader, out io.Writer, password func() (string, error)) (config.Config, bool, error) {
	cfg := config.Default()
	reader := bufio.NewReader(in)
	ask := func(prompt, def string, choices ...string) (string, error) {
		for {
			fmt.Fprint(out, prompt)
			line, err := reader.ReadString('\n')
			if err != nil {
				return "", err
			}
			v := strings.TrimSpace(line)
			if v == "" {
				v = def
			}
			if len(choices) > 0 {
				v = strings.ToLower(v)
			}
			if v != "" && (len(choices) == 0 || slices.Contains(choices, v)) {
				return v, nil
			}
			fmt.Fprintln(out, "输入无效，请重新输入。")
		}
	}
	fmt.Fprintln(out, "欢迎使用 sconnect，完成配置后将在后台连接 VPN。")
	protocol, err := ask("协议 [1] aTrust / 2 EasyConnect：", "1", "1", "2", "atrust", "easyconnect")
	if err != nil {
		return cfg, false, err
	}
	if protocol == "1" || protocol == "atrust" {
		cfg.Protocol = "atrust"
	}
	for {
		server, err := ask("网关（主机名或主机名:端口）：", "")
		if err != nil {
			return cfg, false, err
		}
		host, port, ok := parseGateway(server)
		if ok {
			cfg.ServerAddress, cfg.ServerPort = host, port
			break
		}
		fmt.Fprintln(out, "网关格式无效，请输入域名或 IP，可附加 1–65535 的端口。")
	}
	if cfg.Protocol == "atrust" {
		cfg.LoginDomain, err = ask("登录域 [Radius]：", cfg.LoginDomain)
		if err != nil {
			return cfg, false, err
		}
	}
	cfg.Username, err = ask("用户名：", "")
	if err != nil {
		return cfg, false, err
	}
	cfg.Password, err = password()
	if err != nil {
		return cfg, false, err
	}
	persist, err := ask("是否在个人配置中明文保存密码？[y/N] ", "n", "y", "yes", "n", "no")
	if err != nil {
		return cfg, false, err
	}
	scope, err := ask("本次代理范围 [1] 仅本机 / 2 所有 IPv4 网卡（无认证） / 3 指定 IP：", "1", "1", "2", "3")
	if err != nil {
		return cfg, false, err
	}
	if scope != "1" {
		host := "0.0.0.0"
		if scope == "3" {
			for {
				host, err = ask("本机网卡 IP（两个代理均无认证）：", "")
				if err != nil {
					return cfg, false, err
				}
				if net.ParseIP(host) != nil {
					break
				}
				fmt.Fprintln(out, "IP 地址无效，请重新输入。")
			}
		}
		cfg.SocksBind = net.JoinHostPort(host, "1080")
		cfg.HTTPBind = net.JoinHostPort(host, "1081")
	}
	return cfg, persist == "y" || persist == "yes", nil
}

func parseGateway(server string) (string, int, bool) {
	if server == "" || strings.ContainsAny(server, "/ @\\?#\t") {
		return "", 0, false
	}
	if !strings.Contains(server, ":") || net.ParseIP(server) != nil {
		return server, 443, true
	}
	host, port, err := net.SplitHostPort(server)
	n, parseErr := strconv.Atoi(port)
	return host, n, err == nil && host != "" && parseErr == nil && n > 0 && n <= 65535
}
