package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/terminal"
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
	flags.String("protocol", defaults.Protocol, "VPN 协议，可选 easyconnect 或 atrust")
	flags.String("server", defaults.ServerAddress, "VPN 网关域名或 IP")
	flags.Int("port", defaults.ServerPort, "VPN 网关端口")
	flags.String("username", defaults.Username, "用户名")
	flags.String("password", defaults.Password, "密码（命令行参数可能留在历史记录中）")
	flags.String("totp-secret", defaults.TOTPSecret, "TOTP 密钥")
	flags.String("cert-file", defaults.CertFile, "客户端证书文件路径（.p12）")
	flags.String("cert-password", defaults.CertPassword, "客户端证书密码")
	flags.Bool("disable-server-config", defaults.DisableServerConfig, "不解析网关下发的配置")
	flags.Bool("skip-domain-resource", defaults.SkipDomainResource, "不使用网关下发的域名规则分流")
	flags.Bool("disable-zju-config", defaults.DisableZJUConfig, "禁用浙江大学专用配置（仅 EasyConnect）")
	flags.Bool("disable-remote-dns", defaults.DisableRemoteDNS, "使用本地 DNS")
	flags.Bool("disable-multi-line", defaults.DisableMultiLine, "禁用自动选线")
	flags.Bool("proxy-all", defaults.ProxyAll, "代理全部流量（仅供调试）")
	flags.String("socks-bind", defaults.SocksBind, "SOCKS5 监听地址")
	flags.String("socks-user", defaults.SocksUser, "SOCKS5 用户名")
	flags.String("socks-passwd", defaults.SocksPasswd, "SOCKS5 密码")
	flags.String("http-bind", defaults.HTTPBind, "HTTP 监听地址")
	flags.String("shadowsocks-url", defaults.ShadowsocksURL, "Shadowsocks 监听地址")
	flags.String("dial-direct-proxy", defaults.DialDirectProxy, "未命中 VPN 规则时使用的代理")
	flags.Bool("tcp-tunnel-mode", defaults.TCPTunnelMode, "仅使用 TCP 隧道，禁用三层隧道")
	flags.Bool("tun-mode", defaults.TUNMode, "启用 TUN 模式（实验性）")
	flags.Bool("add-route", defaults.AddRoute, "根据规则为 TUN 网卡添加路由")
	flags.Uint64("dns-ttl", defaults.DNSTTL, "DNS 缓存时间（秒）")
	flags.Bool("debug-dump", defaults.DebugDump, "输出流量调试信息")
	flags.String("debug-pcap-file", defaults.DebugPCAPFile, "将还原后的 VPN 流量写入 PCAP 文件")
	flags.String("debug-tls-log-file", defaults.DebugTLSLogFile, "以 NSS 格式保存 TLS 会话密钥")
	flags.Bool("disable-keep-alive", defaults.DisableKeepAlive, "禁用保活")
	flags.String("keep-alive-url", defaults.KeepAliveURL, "保活请求地址")
	flags.String("remote-dns-server", defaults.RemoteDNSServer, "远程 DNS 服务器地址")
	flags.String("secondary-dns-server", defaults.SecondaryDNSServer, "备用 DNS 服务器地址")
	flags.String("dns-server-bind", defaults.DNSServerBind, "DNS 监听地址")
	flags.String("local-dns-server", defaults.LocalDNSServer, "解析 VPN 网关域名使用的本地 DNS")
	flags.Bool("dns-hijack", defaults.DNSHijack, "将 DNS 查询转交给 sconnect")
	flags.Bool("fake-ip", defaults.FakeIP, "为 DNS 劫持启用虚拟 IP")
	flags.String("graph-code-file", defaults.GraphCodeFile, "图形验证码保存路径")
	flags.String("bind-interface", defaults.BindInterface, "指定连接 VPN 网关的网卡")
	flags.Bool("auto-detect-interface", defaults.AutoDetectInterface, "自动检测并绑定连接 VPN 网关的网卡")
	flags.String("twf-id", defaults.TwfID, "使用已有的 twfID 登录")
	flags.String("auth-type", defaults.AuthType, "aTrust 认证方式")
	flags.String("phone", defaults.Phone, "aTrust 短信登录手机号（含国家代码）")
	flags.String("login-domain", defaults.LoginDomain, "aTrust 登录域")
	flags.Bool("keep-session", defaults.KeepSession, "退出时保留 VPN 会话")
	flags.String("client-data-file", defaults.ClientDataFile, "会话数据文件路径")
	flags.String("cas-ticket", defaults.CasTicket, "aTrust CAS 票据")
	flags.String("oauth2-code", defaults.OAuth2Code, "aTrust OAuth2 授权码")
	flags.String("sid", defaults.SID, "aTrust SID")
	flags.String("device-id", defaults.DeviceID, "aTrust 设备 ID")
	flags.String("sign-key", defaults.SignKey, "aTrust 签名密钥")
	flags.String("resource-file", defaults.ResourceFile, "aTrust 资源文件")
	flags.Int("update-best-nodes-interval", defaults.UpdateBestNodesInterval, "最优节点更新间隔（秒）")
	flags.Int("session-refresh-interval", defaults.SessionRefreshInterval, "aTrust 会话刷新间隔（秒，0 表示禁用）")

	for _, spec := range collectionSpecs {
		flags.String(spec.FlagName, "", spec.Help)
	}

	flags.String("config", "", "配置文件路径，也可用 SCONNECT_CONFIG 指定")
	flags.Bool("version", false, "显示版本")
	flags.Bool("help-all", false, "显示全部选项")
	flags.Bool("logout", false, "退出已保存的 VPN 会话，不启动隧道")
	flags.Bool("auth-info", false, "仅查询 aTrust 认证信息")
	flags.Bool("trust-device", false, "信任当前 aTrust 设备，不连接 VPN")
	flags.Bool("untrust-device", false, "取消信任当前 aTrust 设备，不连接 VPN")
	return flags
}

func loadStartupOptions(args []string, environ func() []string) (startupOptions, *pflag.FlagSet, error) {
	return loadCommandOptions(args, environ, "")
}

func loadCommandOptions(args []string, environ func() []string, action string) (startupOptions, *pflag.FlagSet, error) {
	defaults := config.Default()
	flags := newFlagSet(defaults)
	if action == "configure" {
		flags.Bool("save-password", false, "提示输入密码并明文保存到本机")
	}
	if action != "configure" {
		flags.Bool("lan", false, "本次将本机代理开放到所有 IPv4 网卡")
		flags.Int("socks-port", 0, "本次使用的 SOCKS5 端口（1–65535）")
		flags.Int("http-port", 0, "本次使用的 HTTP 端口（1–65535）")
	}
	flags.Usage = func() {
		printConciseUsage(flags, action)
	}
	if err := flags.Parse(normalizeLegacyArgs(flags, args)); err != nil {
		return startupOptions{}, flags, err
	}
	if helpAll, _ := flags.GetBool("help-all"); helpAll {
		fmt.Fprintln(os.Stderr, "用法：sconnect [命令] [选项]")
		fmt.Fprintln(os.Stderr, "直接运行 sconnect 可在后台连接，首次使用时会引导配置。直接传入连接参数则在前台运行。")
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
		return startupOptions{}, flags, errors.New("--logout 不能与其他操作同时使用")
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
		return startupOptions{}, flags, fmt.Errorf("读取默认配置失败：%w", err)
	}

	allowedKeys := make(map[string]struct{}, len(k.Keys()))
	for _, key := range k.Keys() {
		allowedKeys[key] = struct{}{}
	}

	if configFile != "" {
		if err := k.Load(file.Provider(configFile), toml.Parser()); err != nil {
			return startupOptions{}, flags, fmt.Errorf("解析配置文件 %q 失败：%w", configFile, err)
		}
		if err := normalizeConfigAliases(k); err != nil {
			return startupOptions{}, flags, fmt.Errorf("解析配置文件 %q 失败：%w", configFile, err)
		}
		if err := rejectUnknownKeys(k, allowedKeys); err != nil {
			return startupOptions{}, flags, fmt.Errorf("解析配置文件 %q 失败：%w", configFile, err)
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
		return startupOptions{}, flags, fmt.Errorf("读取环境变量失败：%w", err)
	}
	if err := normalizeConfigAliases(k); err != nil {
		return startupOptions{}, flags, fmt.Errorf("读取环境变量失败：%w", err)
	}
	if err := rejectUnknownKeys(k, allowedKeys); err != nil {
		return startupOptions{}, flags, fmt.Errorf("读取环境变量失败：%w", err)
	}
	if err := applyCollectionValues(k, collectionValuesFromEnvironment(envValues)); err != nil {
		return startupOptions{}, flags, fmt.Errorf("读取环境变量失败：%w", err)
	}

	cliProvider := posflag.ProviderWithFlag(flags, ".", k, func(flag *pflag.Flag) (string, any) {
		key, ok := configKeyForFlag(flag.Name)
		if !ok {
			return "", nil
		}
		return key, posflag.FlagVal(flags, flag)
	})
	if err := k.Load(cliProvider, nil); err != nil {
		return startupOptions{}, flags, fmt.Errorf("读取命令行参数失败：%w", err)
	}

	if err := applyCollectionValues(k, collectionValuesFromFlags(flags)); err != nil {
		return startupOptions{}, flags, err
	}

	var cfg config.Config
	if err := k.Unmarshal("", &cfg); err != nil {
		return startupOptions{}, flags, fmt.Errorf("解析合并后的配置失败：%w", err)
	}
	if logout && cfg.KeepSession && flags.Changed("keep-session") {
		return startupOptions{}, flags, errors.New("--keep-session 和 --logout 不能同时使用")
	}
	if action != "configure" {
		lan, _ := flags.GetBool("lan")
		for _, proxy := range []struct {
			name string
			bind *string
		}{{"socks", &cfg.SocksBind}, {"http", &cfg.HTTPBind}} {
			port, _ := flags.GetInt(proxy.name + "-port")
			if err := proxyBinding(proxy.bind, lan && !flags.Changed(proxy.name+"-bind"), port, flags.Changed(proxy.name+"-port")); err != nil {
				return startupOptions{}, flags, fmt.Errorf("%s 代理：%w", proxy.name, err)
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
			return fmt.Errorf("未知配置项 %q", key)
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
	fmt.Fprintln(os.Stderr, "用法：sconnect [命令] [选项]")
	fmt.Fprintln(os.Stderr, "直接运行 sconnect 可在后台连接，首次使用时会引导配置。直接传入连接参数则在前台运行。")
	fmt.Fprintln(os.Stderr, terminal.Heading.Text(os.Stderr, "\n常用命令"))
	fmt.Fprintln(os.Stderr, `  configure   保存连接配置（--save-password 会明文保存密码）
  start       在后台连接
  status      查看连接和代理状态（--json 输出 JSON）
  doctor      检查网关、隧道、DNS 和代理
  stop        停止后台代理并退出登录（启动时指定 --keep-session 则保留会话）
  logs        查看最近的后台日志
  logout      退出已保存的 VPN 会话`)

	common := []string{
		"protocol", "server", "port", "username", "password",
		"lan", "socks-port", "http-port", "socks-bind", "http-bind", "keep-session", "config", "version", "help-all",
	}
	if action == "configure" {
		common = append([]string{"save-password"}, common...)
	}
	fmt.Fprintln(os.Stderr, terminal.Heading.Text(os.Stderr, "\n常用选项"))
	for _, name := range common {
		f := flags.Lookup(name)
		if f == nil {
			continue
		}
		def := ""
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
			def = fmt.Sprintf("（默认 %s）", f.DefValue)
		}
		fmt.Fprintf(os.Stderr, "  --%-16s %s%s\n", f.Name, f.Usage, def)
	}
	fmt.Fprintln(os.Stderr, "\n运行 sconnect --help-all 查看全部选项。")
}
