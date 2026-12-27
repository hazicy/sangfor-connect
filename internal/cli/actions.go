package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"

	"github.com/hazicy/sangfor-connect/client/atrust"
	"github.com/hazicy/sangfor-connect/internal/app"
	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/terminal"
	"github.com/spf13/pflag"
)

func printError(err error) {
	fmt.Fprintln(os.Stderr, terminal.Failure.Text(os.Stderr, "错误：")+strings.TrimPrefix(err.Error(), "error: "))
}

func zjuServerWorkaround(cfg *config.Config) {
	if cfg.Protocol == "atrust" && cfg.ServerAddress == "rvpn.zju.edu.cn" {
		fmt.Fprintln(os.Stderr, "已将 aTrust 网关切换为 vpn.zju.edu.cn")
		cfg.ServerAddress = "vpn.zju.edu.cn"
	} else if cfg.Protocol == "easyconnect" && cfg.ServerAddress == "vpn.zju.edu.cn" {
		fmt.Fprintln(os.Stderr, "已将 EasyConnect 网关切换为 rvpn.zju.edu.cn")
		cfg.ServerAddress = "rvpn.zju.edu.cn"
	}
}

func validateConfig(cfg config.Config) error {
	if cfg.Protocol != "easyconnect" && cfg.Protocol != "atrust" {
		return fmt.Errorf("不支持的 VPN 协议：%s", cfg.Protocol)
	}
	if cfg.ServerPort < 1 || cfg.ServerPort > 65535 {
		return fmt.Errorf("VPN 网关端口无效：%d", cfg.ServerPort)
	}
	for _, forwarding := range cfg.PortForwardingList {
		if forwarding.NetworkType == "" {
			return errors.New("请指定端口转发协议")
		}
		if forwarding.BindAddress == "" {
			return errors.New("请指定端口转发监听地址")
		}
		if forwarding.RemoteAddress == "" {
			return errors.New("请指定端口转发目标地址")
		}
	}
	for _, entry := range cfg.CustomDNSList {
		if entry.HostName == "" {
			return errors.New("请指定自定义 DNS 记录的主机名")
		}
		if net.ParseIP(entry.IP) == nil {
			return fmt.Errorf("%s 的自定义 DNS 地址无效：%q", entry.HostName, entry.IP)
		}
	}
	for _, domain := range cfg.CustomProxyDomain {
		if !domainPattern.MatchString(domain) {
			return fmt.Errorf("域名无效：%s", domain)
		}
	}
	return nil
}

func validateConnectConfig(cfg config.Config) error {
	if strings.TrimSpace(cfg.ServerAddress) == "" {
		return errors.New("请用 --server 或 SCONNECT_SERVER_ADDRESS 指定 VPN 网关")
	}
	if cfg.Protocol == "easyconnect" {
		if (cfg.Username == "" || cfg.Password == "") && cfg.TwfID == "" {
			return errors.New("请设置 SCONNECT_USERNAME 和 SCONNECT_PASSWORD，或提供 --twf-id")
		}
		return nil
	}

	var primaryCredentialsPresent bool
	switch cfg.AuthType {
	case "":
		primaryCredentialsPresent = cfg.Phone != "" || (cfg.Username != "" && cfg.Password != "")
	case "auth/psw":
		primaryCredentialsPresent = cfg.Username != "" && cfg.Password != ""
	case "auth/smsCheckCode":
		primaryCredentialsPresent = cfg.Phone != ""
	default:
		return nil
	}
	debugCredentialsPresent := cfg.SID != "" && cfg.DeviceID != "" && cfg.ResourceFile != ""
	if !primaryCredentialsPresent && !debugCredentialsPresent && !app.HasRecoverableATrustSession(cfg) {
		return errors.New("请设置 SCONNECT_USERNAME 和 SCONNECT_PASSWORD，或指定 --username 和 --password")
	}
	return nil
}

func initialize(args []string) int {
	options, _, err := loadStartupOptions(args, os.Environ)
	if err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return 0
		}
		printError(err)
		return 1
	}

	if options.ShowVersion {
		fmt.Printf("sconnect %s\n", sconnectVersionString())
		return 0
	}

	conf = options.Config
	if options.Logout {
		if conf.Protocol != "atrust" && conf.Protocol != "easyconnect" {
			fmt.Fprintf(os.Stderr, "协议 %q 不支持退出登录\n", conf.Protocol)
			return 1
		}
		path := conf.ClientDataFile
		if path == "" {
			dir, err := app.SessionDirectory(conf.Protocol)
			if err != nil {
				printError(err)
				return 1
			}
			path, err = app.SavedSessionPath(dir, conf)
			if err != nil {
				printError(err)
				return 1
			}
		}
		err := app.LogoutFile(conf, path, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s 退出失败：%v\n", conf.Protocol, err)
			return 1
		}
		fmt.Printf("已退出 %s 并清除本地会话。\n", conf.Protocol)
		return 0
	}
	if options.AuthInfo {
		if conf.Protocol != "atrust" {
			fmt.Fprintln(os.Stderr, "仅 aTrust 支持查询认证信息")
			return 1
		}
		log.SetOutput(io.Discard)
		info, err := atrust.GetAuthInfoList(conf.ServerAddress, conf.ServerPort, conf.BindInterface, conf.AutoDetectInterface, conf.LocalDNSServer, conf.DebugTLSLogFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "获取认证信息失败：", err)
			return 1
		}
		jsonInfo, err := json.Marshal(info)
		if err != nil {
			fmt.Fprintln(os.Stderr, "无法将认证信息转换为 JSON：", err)
			return 1
		}
		fmt.Println(string(jsonInfo))
		return 0
	}

	if options.TrustDevice || options.UntrustDevice {
		if conf.Protocol != "atrust" {
			fmt.Fprintln(os.Stderr, "仅 aTrust 支持管理可信设备")
			return 1
		}
		if conf.ClientDataFile == "" {
			fmt.Fprintln(os.Stderr, "请用 --client-data-file 指定会话文件")
			return 1
		}
		clientData, err := os.ReadFile(conf.ClientDataFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "无法读取会话文件：%s\n", err)
			return 1
		}
		if err := atrust.SetTrusted(conf.ServerAddress, conf.ServerPort, clientData, options.TrustDevice, conf.BindInterface, conf.AutoDetectInterface, conf.LocalDNSServer, conf.DebugTLSLogFile); err != nil {
			fmt.Fprintln(os.Stderr, "更新设备信任状态失败：", err)
			return 1
		}
		if options.TrustDevice {
			fmt.Println("已将设备设为可信。")
		} else {
			fmt.Println("已取消对该设备的信任。")
		}
		return 0
	}

	if err := validateConnectConfig(conf); err != nil {
		printError(err)
		fmt.Fprintln(os.Stderr, "运行 sconnect --help 查看连接选项。")
		return 1
	}
	return -1
}
