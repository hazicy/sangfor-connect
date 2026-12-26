package app

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/containers/winquit/pkg/winquit"
	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/configs"
	"github.com/hazicy/sangfor-connect/dial"
	"github.com/hazicy/sangfor-connect/internal/hook_func"
	"github.com/hazicy/sangfor-connect/internal/keylog"
	"github.com/hazicy/sangfor-connect/log"
	"github.com/hazicy/sangfor-connect/resolve"
	"github.com/hazicy/sangfor-connect/service"
	"github.com/hazicy/sangfor-connect/stack"
	"github.com/hazicy/sangfor-connect/stack/gvisor"
	"github.com/hazicy/sangfor-connect/stack/tcptunnel"
	"github.com/hazicy/sangfor-connect/stack/tun"
	"github.com/hazicy/sangfor-connect/underlay"
)

// Hooks connects the app runner to CLI/daemon lifecycle callbacks.
type Hooks struct {
	Version     string
	Challenge   authchallenge.Handler
	Stop        <-chan struct{}
	NotifyReady func(func() string) error
	Complete    func(string)
}

// Run starts the VPN client, network stack, and local proxy services, blocking
// until shutdown. It returns the desired process exit code.
func Run(conf configs.Config, hooks Hooks) (code int) {
	log.Init()
	log.Println("Start sconnect " + hooks.Version)
	if conf.DebugDump {
		log.EnableDebug()
	}
	if errs := hook_func.ExecInitialFunc(context.Background(), conf); errs != nil {
		for _, err := range errs {
			log.Printf("Initial sconnect failed: %s", err)
		}
		return 1
	}

	underlayDialer, underlayErr := underlay.New(underlay.Options{
		InterfaceName:  conf.BindInterface,
		AutoDetect:     conf.AutoDetectInterface,
		DebugPCAPFile:  conf.DebugPCAPFile,
		LocalDNSServer: conf.LocalDNSServer,
	})
	if underlayErr != nil {
		log.Printf("Create underlay dialer: %v", underlayErr)
		return 1
	}
	tlsKeyLogWriter, tlsKeyLogErr := keylog.Open(conf.DebugTLSLogFile)
	if tlsKeyLogErr != nil {
		_ = underlayDialer.Close()
		log.Printf("Create TLS key log: %v", tlsKeyLogErr)
		return 1
	}
	if conf.DebugPCAPFile != "" {
		log.Printf("VPN underlay PCAP capture enabled: %s", conf.DebugPCAPFile)
	}
	if conf.DebugTLSLogFile != "" {
		log.Printf("TLS key logging enabled: %s", conf.DebugTLSLogFile)
	}

	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if hooks.Stop != nil {
		signal.Ignore(syscall.SIGHUP)
	} else {
		signals = append(signals, syscall.SIGHUP)
	}
	shutdown, fail := context.WithCancelCause(context.Background())
	cancelShutdown := func() { fail(nil) }
	defer cancelShutdown()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, signals...)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case sig := <-sigCh:
			log.Printf("Received signal %q, shutting down...", sig)
			cancelShutdown()
		case <-hooks.Stop:
			log.Println("Received background stop command, shutting down...")
			cancelShutdown()
		case <-shutdown.Done():
		}
	}()

	provider, err := GetProvider(conf.Protocol)
	if err != nil {
		_ = underlayDialer.Close()
		if tlsKeyLogWriter != nil {
			_ = tlsKeyLogWriter.Close()
		}
		log.Printf("VPN protocol error: %v", err)
		return 1
	}

	vpnClient, handle, err := provider.Connect(shutdown, &conf, ConnectDeps{
		OnFailure:       fail,
		Challenge:       hooks.Challenge,
		UnderlayDialer:  underlayDialer,
		TLSKeyLogWriter: tlsKeyLogWriter,
	})
	defer func() {
		cancelShutdown()
		errs := hook_func.ExecTerminalFunc(context.Background())
		ok := handle.Finish(conf)
		result := handle.StopResult(conf, ok)
		if len(errs) > 0 {
			result = "error: local shutdown incomplete, check background.log. " + result
		}
		if hooks.Complete != nil {
			hooks.Complete(result)
		}
		if !ok || len(errs) > 0 {
			code = 1
		}
	}()
	hook_func.RegisterTerminalFunc("CloseUnderlayDialer", func(ctx context.Context) error {
		return underlayDialer.Close()
	})
	if tlsKeyLogWriter != nil {
		hook_func.RegisterTerminalFunc("CloseTLSKeyLog", func(ctx context.Context) error {
			return tlsKeyLogWriter.Close()
		})
	}

	if err != nil {
		log.Printf("VPN client setup error: %s", err)
		return 1
	}
	log.Printf("VPN client started")
	hook_func.RegisterTerminalFunc("CloseVPNClient", func(context.Context) error { vpnClient.Close(); return nil })
	ipResources, err := vpnClient.IPResources()
	if err != nil && !conf.DisableServerConfig {
		log.Println("No IP resources")
	}

	ipSet, err := vpnClient.IPSet()
	if err != nil && !conf.DisableServerConfig {
		log.Println("No IP set")
	}

	domainResources, err := vpnClient.DomainResources()
	if err != nil && !conf.DisableServerConfig {
		log.Println("No domain resources")
	}

	dnsResource, err := vpnClient.DNSResource()
	if err != nil && !conf.DisableServerConfig {
		log.Println("No DNS resource")
	}

	ipResources, ipSet, domainResources = provider.EnrichResources(conf, ipResources, ipSet, domainResources)

	startupFailed := func(err error) int { log.Printf("Startup failed: %v", err); return 1 }
	var vpnStack stack.Runtime
	if conf.TCPTunnelMode {
		vpnStack, err = tcptunnel.NewStack(vpnClient)
		if err != nil {
			return startupFailed(fmt.Errorf("TCP Tunnel stack setup error: %w", err))
		}
	} else if conf.TUNMode {
		vpnTUNStack, err := tun.NewStack(vpnClient, conf.DNSHijack, conf.FakeIP, ipResources)
		if err != nil {
			return startupFailed(fmt.Errorf("Tun stack setup error, make sure you are root user : %w", err))
		}

		if conf.AddRoute && ipSet != nil {
			for _, prefix := range ipSet.Prefixes() {
				log.Printf("Add route to %s", prefix.String())
				_ = vpnTUNStack.AddRoute(prefix.String())
			}
		} else if !conf.AddRoute {
			for _, route := range provider.DefaultTUNRoutes(conf) {
				log.Printf("Add route to %s", route)
				_ = vpnTUNStack.AddRoute(route)
			}
		}

		if conf.FakeIP {
			_ = vpnTUNStack.AddRoute("198.18.0.0/16")
		}

		vpnStack = vpnTUNStack
	} else {
		vpnStack, err = gvisor.NewStack(vpnClient)
		if err != nil {
			return startupFailed(fmt.Errorf("gVisor stack setup error: %w", err))
		}
	}

	hijack := conf.TUNMode && conf.DNSHijack && !conf.TCPTunnelMode
	useRemoteDNS := !conf.DisableRemoteDNS
	remoteDNSServer := conf.RemoteDNSServer
	policyDNSServers, _ := vpnClient.DNSServers()
	if useRemoteDNS && remoteDNSServer == "auto" {
		remoteDNSServer, err = vpnClient.DNSServer()
		if err != nil {
			useRemoteDNS = false
			remoteDNSServer = "10.10.0.21"
			log.Println("No DNS server provided by server. Disable remote DNS")
		} else {
			log.Printf("Use DNS server %s provided by server", remoteDNSServer)
		}
	}
	secondaryDNSServer := conf.SecondaryDNSServer
	if secondaryDNSServer == "auto" {
		secondaryDNSServer = "114.114.114.114"
		if len(policyDNSServers) > 1 {
			secondaryDNSServer = policyDNSServers[1]
			log.Printf("Use secondary DNS server %s provided by server", secondaryDNSServer)
		}
	}

	if hijack && runtime.GOOS == "darwin" && (secondaryDNSServer == "" || secondaryDNSServer == "127.0.0.1") {
		return startupFailed(fmt.Errorf("set a secondary DNS server distinct from the local DNS listener"))
	}
	vpnResolver := resolve.NewResolver(
		vpnStack,
		remoteDNSServer,
		secondaryDNSServer,
		conf.DNSTTL,
		domainResources,
		dnsResource,
		useRemoteDNS,
	)
	if recovery, ok := vpnClient.(interface {
		WaitForDNSRecovery(context.Context, net.IP) bool
	}); ok && useRemoteDNS {
		server := net.ParseIP(remoteDNSServer)
		vpnResolver.ProtectVPNDomains(ipSet, func(ctx context.Context) bool { return recovery.WaitForDNSRecovery(ctx, server) })
	}
	hook_func.RegisterTerminalFunc("CloseResolver", func(ctx context.Context) error {
		vpnResolver.Close()
		return nil
	})

	for _, customDns := range conf.CustomDNSList {
		ipAddr := net.ParseIP(customDns.IP)
		if ipAddr == nil {
			log.Printf("Custom DNS for host name %s is invalid, SKIP", customDns.HostName)
			continue
		}
		vpnResolver.SetPermanentDNS(customDns.HostName, ipAddr)
		log.Printf("Add custom DNS: %s -> %s\n", customDns.HostName, customDns.IP)
	}
	localResolver := service.NewDnsServer(vpnResolver, []string{remoteDNSServer, secondaryDNSServer})
	vpnStack.SetupResolve(localResolver)
	vpnStack.SetupIPPool(vpnResolver.IPPool)

	if err := vpnStack.Start(fail); err != nil {
		return startupFailed(err)
	}

	vpnDialer := dial.NewDialer(vpnStack, vpnResolver, ipResources, conf.ProxyAll, conf.DialDirectProxy)
	vpnDialer.SetDirectDialer(underlayDialer.DialContext)

	if conf.DNSServerBind != "" {
		if err := service.StartDNS(conf.DNSServerBind, localResolver, fail); err != nil {
			return startupFailed(err)
		}
	}
	if hijack {
		// macOS system DNS must remain reachable across virtual IP changes.
		host := "127.0.0.1"
		if runtime.GOOS != "darwin" {
			ip, err := vpnClient.IP()
			if err != nil {
				return startupFailed(err)
			}
			host = ip.String()
		}
		addr := net.JoinHostPort(host, "53")
		if conf.DNSServerBind != addr && conf.DNSServerBind != ":53" && conf.DNSServerBind != "0.0.0.0:53" {
			if err := service.StartDNS(addr, localResolver, fail); err != nil {
				return startupFailed(err)
			}
		}
	}
	if conf.SocksBind != "" {
		l, err := net.Listen("tcp", conf.SocksBind)
		if err != nil {
			return startupFailed(fmt.Errorf("SOCKS5: %w", err))
		}
		go service.NewSocks5Server(l, vpnDialer, vpnResolver, conf.SocksUser, conf.SocksPasswd)()
	}
	if conf.HTTPBind != "" {
		l, err := net.Listen("tcp", conf.HTTPBind)
		if err != nil {
			return startupFailed(fmt.Errorf("HTTP: %w", err))
		}
		go service.NewHTTPProxyServer(l, vpnDialer)()
	}
	if conf.ShadowsocksURL != "" {
		if err := service.StartShadowsocks(vpnDialer, conf.ShadowsocksURL); err != nil {
			return startupFailed(err)
		}
	}
	for _, p := range conf.PortForwardingList {
		switch p.NetworkType {
		case "tcp":
			err = service.StartTCPForwarding(vpnDialer.Dial, p.BindAddress, p.RemoteAddress, fail)
		case "udp":
			err = service.StartUDPForwarding(vpnStack, p.BindAddress, p.RemoteAddress)
		default:
			err = fmt.Errorf("unknown forwarding network %q", p.NetworkType)
		}
		if err != nil {
			return startupFailed(err)
		}
	}
	if hijack && shutdown.Err() == nil {
		if err := hook_func.ConfigureDNS(); err != nil {
			return startupFailed(err)
		}
	}
	if !conf.DisableKeepAlive {
		if conf.KeepAliveURL == "" && !useRemoteDNS {
			log.Println("Keep alive is disabled because remote DNS is disabled, and no KeepAliveURL is provided")
		} else {
			keepAliveCtx, keepAliveCancel := context.WithCancel(context.Background())
			hook_func.RegisterTerminalFunc("CloseKeepAlive", func(ctx context.Context) error {
				keepAliveCancel()
				return nil
			})
			go service.KeepAlive(keepAliveCtx, vpnResolver, vpnDialer, conf.KeepAliveURL)
		}
	}

	if shutdown.Err() == nil && hooks.NotifyReady != nil {
		var status func() string
		if reporter, ok := vpnClient.(interface{ TunnelStatus() string }); ok {
			status = reporter.TunnelStatus
		}
		if err := hooks.NotifyReady(status); err != nil {
			log.Printf("Startup terminal disconnected: %v", err)
			fail(err)
		}
	}
	if runtime.GOOS == "windows" {
		done := make(chan os.Signal, 1)
		winquit.SimulateSigTermOnQuit(done)
		select {
		case <-done:
		case <-shutdown.Done():
		}
	} else {
		<-shutdown.Done()
	}

	if cause := context.Cause(shutdown); cause != nil && cause != context.Canceled {
		log.Printf("Stopping sconnect: %v", cause)
		return 1
	}
	return 0
}
