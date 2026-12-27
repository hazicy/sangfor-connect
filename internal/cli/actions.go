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
	"github.com/spf13/pflag"
)

func zjuServerWorkaround(cfg *config.Config) {
	if cfg.Protocol == "atrust" && cfg.ServerAddress == "rvpn.zju.edu.cn" {
		fmt.Fprintln(os.Stderr, "sconnect: switched default aTrust server address to vpn.zju.edu.cn")
		cfg.ServerAddress = "vpn.zju.edu.cn"
	} else if cfg.Protocol == "easyconnect" && cfg.ServerAddress == "vpn.zju.edu.cn" {
		fmt.Fprintln(os.Stderr, "sconnect: switched default EasyConnect server address to rvpn.zju.edu.cn")
		cfg.ServerAddress = "rvpn.zju.edu.cn"
	}
}

func validateConfig(cfg config.Config) error {
	if cfg.Protocol != "easyconnect" && cfg.Protocol != "atrust" {
		return fmt.Errorf("unsupported VPN protocol: %s", cfg.Protocol)
	}
	if cfg.ServerPort < 1 || cfg.ServerPort > 65535 {
		return fmt.Errorf("invalid VPN server port: %d", cfg.ServerPort)
	}
	for _, forwarding := range cfg.PortForwardingList {
		if forwarding.NetworkType == "" {
			return errors.New("sconnect: port forwarding network type is not set")
		}
		if forwarding.BindAddress == "" {
			return errors.New("sconnect: port forwarding bind address is not set")
		}
		if forwarding.RemoteAddress == "" {
			return errors.New("sconnect: port forwarding remote address is not set")
		}
	}
	for _, entry := range cfg.CustomDNSList {
		if entry.HostName == "" {
			return errors.New("sconnect: custom DNS host name is not set")
		}
		if net.ParseIP(entry.IP) == nil {
			return fmt.Errorf("invalid custom DNS IP for %s: %q", entry.HostName, entry.IP)
		}
	}
	for _, domain := range cfg.CustomProxyDomain {
		if !domainPattern.MatchString(domain) {
			return fmt.Errorf("sconnect: %s is not a valid domain", domain)
		}
	}
	return nil
}

func validateConnectConfig(cfg config.Config) error {
	if strings.TrimSpace(cfg.ServerAddress) == "" {
		return errors.New("missing VPN gateway: set --server or SCONNECT_SERVER_ADDRESS")
	}
	if cfg.Protocol == "easyconnect" {
		if (cfg.Username == "" || cfg.Password == "") && cfg.TwfID == "" {
			return errors.New("sconnect: missing required credentials (set SCONNECT_USERNAME and SCONNECT_PASSWORD or provide --twf-id)")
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
		return errors.New("sconnect: missing required credentials (set SCONNECT_USERNAME and SCONNECT_PASSWORD or provide --username/--password)")
	}
	return nil
}

func initialize(args []string) int {
	options, _, err := loadStartupOptions(args, os.Environ)
	if err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	if options.ShowVersion {
		fmt.Printf("sconnect %s\n", sconnectVersionString())
		return 0
	}

	conf = options.Config
	if options.Logout {
		if conf.Protocol != "atrust" && conf.Protocol != "easyconnect" {
			fmt.Fprintf(os.Stderr, "-logout is not supported by protocol %q\n", conf.Protocol)
			return 1
		}
		path := conf.ClientDataFile
		if path == "" {
			dir, err := app.SessionDirectory(conf.Protocol)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			path, err = app.SavedSessionPath(dir, conf)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		err := app.LogoutFile(conf, path, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %s logout failed: %v\n", conf.Protocol, err)
			return 1
		}
		fmt.Printf("Logged out of %s and cleared saved session.\n", conf.Protocol)
		return 0
	}
	if options.AuthInfo {
		if conf.Protocol != "atrust" {
			fmt.Fprintln(os.Stderr, "Auth info is only supported by the atrust protocol")
			return 1
		}
		log.SetOutput(io.Discard)
		info, err := atrust.GetAuthInfoList(conf.ServerAddress, conf.ServerPort, conf.BindInterface, conf.AutoDetectInterface, conf.LocalDNSServer, conf.DebugTLSLogFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Get auth info list error:", err)
			return 1
		}
		jsonInfo, err := json.Marshal(info)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Error marshaling auth info:", err)
			return 1
		}
		fmt.Println(string(jsonInfo))
		return 0
	}

	if options.TrustDevice || options.UntrustDevice {
		if conf.Protocol != "atrust" {
			fmt.Fprintln(os.Stderr, "Trust/Untrust device is only supported by the atrust protocol")
			return 1
		}
		if conf.ClientDataFile == "" {
			fmt.Fprintln(os.Stderr, "Client data file is required for trust/untrust device")
			return 1
		}
		clientData, err := os.ReadFile(conf.ClientDataFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: failed to read client data file: %s\n", err)
			return 1
		}
		if err := atrust.SetTrusted(conf.ServerAddress, conf.ServerPort, clientData, options.TrustDevice, conf.BindInterface, conf.AutoDetectInterface, conf.LocalDNSServer, conf.DebugTLSLogFile); err != nil {
			fmt.Fprintln(os.Stderr, "Error: trust/untrust device failed:", err)
			return 1
		}
		if options.TrustDevice {
			fmt.Println("Device trusted successfully.")
		} else {
			fmt.Println("Device untrusted successfully.")
		}
		return 0
	}

	if err := validateConnectConfig(conf); err != nil {
		fmt.Fprintln(os.Stderr, err)
		fmt.Fprintln(os.Stderr, "Run sconnect --help for connection options.")
		return 1
	}
	return -1
}
