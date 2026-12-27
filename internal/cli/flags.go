package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/knadh/koanf/parsers/toml/v2"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/providers/posflag"
	"github.com/knadh/koanf/providers/structs"
	"github.com/knadh/koanf/v2"
	"github.com/spf13/pflag"
)

const envPrefix = "SCONNECT_"

var (
	sconnectVersion = "dev"
	CommitID        string
)

type startupOptions struct {
	Config        config.Config
	ShowVersion   bool
	AuthInfo      bool
	TrustDevice   bool
	UntrustDevice bool
	Logout        bool
}

type configAlias struct {
	LegacyKey     string
	CanonicalKey  string
	LegacyFlag    string
	CanonicalFlag string
}

var configAliases = []configAlias{
	{"disable_zju_dns", "disable_remote_dns", "disable-zju-dns", "disable-remote-dns"},
	{"zju_dns_server", "remote_dns_server", "zju-dns-server", "remote-dns-server"},
}

func sconnectVersionString() string {
	if CommitID != "" {
		return sconnectVersion + "-" + CommitID
	}
	return sconnectVersion
}

func newFlagSet(defaults config.Config) *pflag.FlagSet {
	flags := pflag.NewFlagSet("sconnect", pflag.ContinueOnError)
	flags.String("protocol", defaults.Protocol, "Protocol (easyconnect, atrust)")
	flags.String("server", defaults.ServerAddress, "EasyConnect/aTrust server address")
	flags.Int("port", defaults.ServerPort, "EasyConnect/aTrust port address")
	flags.String("username", defaults.Username, "Your username")
	flags.String("password", defaults.Password, "Your password")
	flags.String("totp-secret", defaults.TOTPSecret, "TOTP secret")
	flags.String("cert-file", defaults.CertFile, "Client certificate p12 file path for certificate login")
	flags.String("cert-password", defaults.CertPassword, "Client certificate password")
	flags.Bool("disable-server-config", defaults.DisableServerConfig, "Don't parse server config")
	flags.Bool("skip-domain-resource", defaults.SkipDomainResource, "Don't use server domain resource to decide whether to use RVPN")
	flags.Bool("disable-zju-config", defaults.DisableZJUConfig, "Don't use ZJU config (for easyconnect protocol only)")
	flags.Bool("disable-remote-dns", defaults.DisableRemoteDNS, "Use local DNS instead of remote DNS")
	flags.Bool("disable-multi-line", defaults.DisableMultiLine, "Disable multi line auto select")
	flags.Bool("proxy-all", defaults.ProxyAll, "Proxy all traffic (only for debug usage)")
	flags.String("socks-bind", defaults.SocksBind, "The address SOCKS5 server listens on")
	flags.String("socks-user", defaults.SocksUser, "SOCKS5 username")
	flags.String("socks-passwd", defaults.SocksPasswd, "SOCKS5 password")
	flags.String("http-bind", defaults.HTTPBind, "The address HTTP server listens on")
	flags.String("shadowsocks-url", defaults.ShadowsocksURL, "The address Shadowsocks server listens on")
	flags.String("dial-direct-proxy", defaults.DialDirectProxy, "Dial with proxy when a connection doesn't match RVPN rules")
	flags.Bool("tcp-tunnel-mode", defaults.TCPTunnelMode, "Use TCP tunnel only and disable L3 tunnel")
	flags.Bool("tun-mode", defaults.TUNMode, "Enable TUN mode (experimental)")
	flags.Bool("add-route", defaults.AddRoute, "Add route from rules for TUN interface")
	flags.Uint64("dns-ttl", defaults.DNSTTL, "DNS record time to live in seconds")
	flags.Bool("debug-dump", defaults.DebugDump, "Enable traffic debug dump")
	flags.String("debug-pcap-file", defaults.DebugPCAPFile, "Save reconstructed VPN traffic to a PCAP file")
	flags.String("debug-tls-log-file", defaults.DebugTLSLogFile, "Save TLS session secrets in NSS key log format")
	flags.Bool("disable-keep-alive", defaults.DisableKeepAlive, "Disable keep alive")
	flags.String("keep-alive-url", defaults.KeepAliveURL, "Keep alive URL")
	flags.String("remote-dns-server", defaults.RemoteDNSServer, "Remote DNS server address")
	flags.String("secondary-dns-server", defaults.SecondaryDNSServer, "Secondary DNS server address")
	flags.String("dns-server-bind", defaults.DNSServerBind, "The address DNS server listens on")
	flags.String("local-dns-server", defaults.LocalDNSServer, "DNS server used to resolve the VPN server hostname")
	flags.Bool("dns-hijack", defaults.DNSHijack, "Hijack DNS queries to sconnect")
	flags.Bool("fake-ip", defaults.FakeIP, "Enable Fake IP for DNS hijack")
	flags.String("graph-code-file", defaults.GraphCodeFile, "Graph Check Code File")
	flags.String("bind-interface", defaults.BindInterface, "Bind VPN underlay connections to this network interface")
	flags.Bool("auto-detect-interface", defaults.AutoDetectInterface, "Automatically detect and bind the VPN underlay interface")
	flags.String("twf-id", defaults.TwfID, "Login using captured twfID")
	flags.String("auth-type", defaults.AuthType, "aTrust authentication type")
	flags.String("phone", defaults.Phone, "Phone number with country code for aTrust SMS login")
	flags.String("login-domain", defaults.LoginDomain, "aTrust login domain")
	flags.Bool("keep-session", defaults.KeepSession, "Keep the VPN session on exit instead of logging out")
	flags.String("client-data-file", defaults.ClientDataFile, "Session data file path")
	flags.String("cas-ticket", defaults.CasTicket, "aTrust CAS Ticket")
	flags.String("oauth2-code", defaults.OAuth2Code, "aTrust OAuth2 code")
	flags.String("sid", defaults.SID, "aTrust SID")
	flags.String("device-id", defaults.DeviceID, "aTrust Device ID")
	flags.String("sign-key", defaults.SignKey, "aTrust Sign Key")
	flags.String("resource-file", defaults.ResourceFile, "aTrust Resource File")
	flags.Int("update-best-nodes-interval", defaults.UpdateBestNodesInterval, "Interval to update best nodes in seconds")
	flags.Int("session-refresh-interval", defaults.SessionRefreshInterval, "aTrust session refresh interval in seconds (0 disables)")

	for _, spec := range collectionSpecs {
		flags.String(spec.FlagName, "", spec.Help)
	}

	flags.String("config", "", "Config file (can also be set with SCONNECT_CONFIG)")
	flags.Bool("version", false, "Show version")
	flags.Bool("help-all", false, "Show all options including advanced, protocol-specific, and debug flags")
	flags.Bool("logout", false, "Log out the saved VPN session without starting a tunnel")
	flags.Bool("auth-info", false, "Fetch aTrust authentication information, but do not login")
	flags.Bool("trust-device", false, "Trust the current device for aTrust, but do not connect")
	flags.Bool("untrust-device", false, "Untrust the current device for aTrust, but do not connect")
	return flags
}

func loadStartupOptions(args []string, environ func() []string) (startupOptions, *pflag.FlagSet, error) {
	return loadCommandOptions(args, environ, "")
}

func loadCommandOptions(args []string, environ func() []string, action string) (startupOptions, *pflag.FlagSet, error) {
	defaults := config.Default()
	flags := newFlagSet(defaults)
	if action == "configure" {
		flags.Bool("save-password", false, "Prompt for and store a plaintext password in the private profile")
	}
	if action != "configure" {
		flags.Bool("lan", false, "Share loopback proxies on all IPv4 interfaces for this run")
		flags.Int("socks-port", 0, "Override the configured SOCKS5 port (1-65535)")
		flags.Int("http-port", 0, "Override the configured HTTP port (1-65535)")
	}
	flags.Usage = func() {
		printConciseUsage(flags, action)
	}
	if err := flags.Parse(normalizeLegacyArgs(flags, args)); err != nil {
		return startupOptions{}, flags, err
	}
	if helpAll, _ := flags.GetBool("help-all"); helpAll {
		fmt.Fprintln(os.Stderr, "Usage: sconnect [configure|start|status|doctor|stop|logs|logout] [options]")
		fmt.Fprintln(os.Stderr, "Run sconnect alone in a terminal for guided background startup. Connection flags run in the foreground.")
		fmt.Fprintln(os.Stderr)
		flags.PrintDefaults()
		return startupOptions{}, flags, pflag.ErrHelp
	}

	showVersion, _ := flags.GetBool("version")
	logout, _ := flags.GetBool("logout")
	authInfo, _ := flags.GetBool("auth-info")
	trustDevice, _ := flags.GetBool("trust-device")
	untrustDevice, _ := flags.GetBool("untrust-device")
	configFile, _ := flags.GetString("config")
	options := startupOptions{
		ShowVersion:   showVersion,
		AuthInfo:      authInfo,
		Logout:        logout,
		TrustDevice:   trustDevice,
		UntrustDevice: untrustDevice,
	}
	if logout && (showVersion || authInfo || trustDevice || untrustDevice) {
		return startupOptions{}, flags, errors.New("-logout cannot be combined with another action")
	}
	if options.ShowVersion {
		return options, flags, nil
	}

	if logout {
		defaults.Protocol = "atrust"
	}
	envValues := environ()
	if !flags.Lookup("config").Changed {
		if path, ok := lookupEnvironment(envValues, envPrefix+"CONFIG"); ok {
			configFile = path
		}
	}

	k := koanf.New(".")
	if err := k.Load(structs.Provider(defaults, "koanf"), nil); err != nil {
		return startupOptions{}, flags, fmt.Errorf("load config defaults: %w", err)
	}

	allowedKeys := make(map[string]struct{}, len(k.Keys()))
	for _, key := range k.Keys() {
		allowedKeys[key] = struct{}{}
	}

	if configFile != "" {
		if err := k.Load(file.Provider(configFile), toml.Parser()); err != nil {
			return startupOptions{}, flags, fmt.Errorf("parse config %q: %w", configFile, err)
		}
		if err := normalizeConfigAliases(k); err != nil {
			return startupOptions{}, flags, fmt.Errorf("parse config %q: %w", configFile, err)
		}
		if err := rejectUnknownKeys(k, allowedKeys); err != nil {
			return startupOptions{}, flags, fmt.Errorf("parse config %q: %w", configFile, err)
		}
	}

	envProvider := env.Provider(".", env.Opt{
		Prefix:      envPrefix,
		EnvironFunc: func() []string { return envValues },
		TransformFunc: func(key, value string) (string, any) {
			key = strings.ToLower(strings.TrimPrefix(key, envPrefix))
			if key == "config" || isCollectionEnvKey(key) {
				return "", nil
			}
			return key, value
		},
	})
	if err := k.Load(envProvider, nil); err != nil {
		return startupOptions{}, flags, fmt.Errorf("load environment: %w", err)
	}
	if err := normalizeConfigAliases(k); err != nil {
		return startupOptions{}, flags, fmt.Errorf("load environment: %w", err)
	}
	if err := rejectUnknownKeys(k, allowedKeys); err != nil {
		return startupOptions{}, flags, fmt.Errorf("load environment: %w", err)
	}
	if err := applyCollectionValues(k, collectionValuesFromEnvironment(envValues)); err != nil {
		return startupOptions{}, flags, fmt.Errorf("load environment: %w", err)
	}

	cliProvider := posflag.ProviderWithFlag(flags, ".", k, func(flag *pflag.Flag) (string, any) {
		key, ok := configKeyForFlag(flag.Name)
		if !ok {
			return "", nil
		}
		return key, posflag.FlagVal(flags, flag)
	})
	if err := k.Load(cliProvider, nil); err != nil {
		return startupOptions{}, flags, fmt.Errorf("load command line: %w", err)
	}

	if err := applyCollectionValues(k, collectionValuesFromFlags(flags)); err != nil {
		return startupOptions{}, flags, err
	}

	var cfg config.Config
	if err := k.Unmarshal("", &cfg); err != nil {
		return startupOptions{}, flags, fmt.Errorf("decode merged configuration: %w", err)
	}
	if logout && cfg.KeepSession && flags.Changed("keep-session") {
		return startupOptions{}, flags, errors.New("-keep-session conflicts with -logout")
	}
	if action != "configure" {
		lan, _ := flags.GetBool("lan")
		for _, proxy := range []struct {
			name string
			bind *string
		}{{"socks", &cfg.SocksBind}, {"http", &cfg.HTTPBind}} {
			port, _ := flags.GetInt(proxy.name + "-port")
			if err := proxyBinding(proxy.bind, lan && !flags.Changed(proxy.name+"-bind"), port, flags.Changed(proxy.name+"-port")); err != nil {
				return startupOptions{}, flags, fmt.Errorf("%s proxy: %w", proxy.name, err)
			}
		}
	}
	zjuServerWorkaround(&cfg)
	if err := validateConfig(cfg); err != nil {
		return startupOptions{}, flags, err
	}

	options.Config = cfg
	return options, flags, nil
}

func normalizeLegacyArgs(flags *pflag.FlagSet, args []string) []string {
	normalized := append([]string(nil), args...)
	expectValue := false
	stopParsing := false
	for i, arg := range normalized {
		if stopParsing {
			continue
		}
		if expectValue {
			expectValue = false
			continue
		}
		if arg == "--" {
			stopParsing = true
			continue
		}
		if arg == "-h" {
			normalized[i] = "--help"
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name := strings.TrimLeft(arg, "-")
		hasValue := false
		if index := strings.IndexByte(name, '='); index >= 0 {
			name = name[:index]
			hasValue = true
		}
		flag := flags.Lookup(name)
		if flag != nil && !strings.HasPrefix(arg, "--") {
			normalized[i] = "-" + arg
		}
		if flag != nil && flag.NoOptDefVal == "" && !hasValue {
			expectValue = true
		}
	}
	return normalized
}

func lookupEnvironment(environ []string, name string) (string, bool) {
	prefix := name + "="
	for _, item := range environ {
		if strings.HasPrefix(item, prefix) {
			return strings.TrimPrefix(item, prefix), true
		}
	}
	return "", false
}

func rejectUnknownKeys(k *koanf.Koanf, allowed map[string]struct{}) error {
	for _, key := range k.Keys() {
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("unknown configuration key %q", key)
		}
	}
	return nil
}

func normalizeConfigAliases(k *koanf.Koanf) error {
	for _, alias := range configAliases {
		if k.Exists(alias.LegacyKey) {
			if err := k.Set(alias.CanonicalKey, k.Get(alias.LegacyKey)); err != nil {
				return err
			}
		}
		k.Delete(alias.LegacyKey)
	}
	return nil
}

func isCollectionEnvKey(key string) bool {
	for _, spec := range collectionSpecs {
		if string(spec.Key) == key {
			return true
		}
	}
	return false
}

func configKeyForFlag(name string) (string, bool) {
	for _, alias := range configAliases {
		if name == alias.LegacyFlag || name == alias.CanonicalFlag {
			return alias.CanonicalKey, true
		}
	}
	switch name {
	case "lan", "socks-port", "http-port", "config", "version", "help-all", "logout", "auth-info", "trust-device", "untrust-device":
		return "", false
	case "server":
		return "server_address", true
	case "port":
		return "server_port", true
	}
	for _, spec := range collectionSpecs {
		if spec.FlagName == name {
			return "", false
		}
	}
	return strings.ReplaceAll(name, "-", "_"), true
}

func printConciseUsage(flags *pflag.FlagSet, action string) {
	fmt.Fprintln(os.Stderr, "Usage: sconnect [configure|start|status|doctor|stop|logs|logout] [options]")
	fmt.Fprintln(os.Stderr, "Run sconnect alone in a terminal for guided background startup. Connection flags run in the foreground.")
	fmt.Fprintln(os.Stderr, "\nCommands:")
	fmt.Fprintln(os.Stderr, "  configure   Save default VPN profile (use --save-password to store password)")
	fmt.Fprintln(os.Stderr, "  start       Start the proxy in the background")
	fmt.Fprintln(os.Stderr, "  status      Show VPN and proxy status (use --json for scripts)")
	fmt.Fprintln(os.Stderr, "  doctor      Check the gateway, tunnel, DNS and proxies")
	fmt.Fprintln(os.Stderr, "  stop        Stop the background proxy and log out (unless --keep-session)")
	fmt.Fprintln(os.Stderr, "  logs        Show recent background proxy logs")
	fmt.Fprintln(os.Stderr, "  logout      Log out the saved VPN session")

	common := []string{
		"protocol", "server", "port", "username", "password",
		"lan", "socks-port", "http-port", "socks-bind", "http-bind", "keep-session", "config", "version", "help-all",
	}
	if action == "configure" {
		common = append([]string{"save-password"}, common...)
	}
	fmt.Fprintln(os.Stderr, "\nCommon Options:")
	for _, name := range common {
		f := flags.Lookup(name)
		if f == nil {
			continue
		}
		def := ""
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
			def = fmt.Sprintf(" (default %q)", f.DefValue)
		}
		fmt.Fprintf(os.Stderr, "  --%-16s %s%s\n", f.Name, f.Usage, def)
	}
	fmt.Fprintln(os.Stderr, "\nRun with --help-all to see all advanced, protocol-specific, and debug options.")
}
