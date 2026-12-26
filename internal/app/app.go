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
func Run(conf configs.Config, hooks Hooks) int {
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

	bind := func(addr, name string) net.Listener {
		if addr == "" {
			return nil
		}
		l, err := net.Listen("tcp", addr)
		if err != nil {
			log.Fatalf("%s listen failed: %s", name, err)
		}
		return l
	}
	socksListener := bind(conf.SocksBind, "SOCKS5")
	httpListener := bind(conf.HTTPBind, "HTTP")

	underlayDialer, underlayErr := underlay.New(underlay.Options{
		InterfaceName:  conf.BindInterface,
		AutoDetect:     conf.AutoDetectInterface,
		DebugPCAPFile:  conf.DebugPCAPFile,
		LocalDNSServer: conf.LocalDNSServer,
	})
	if underlayErr != nil {
		log.Fatalf("Create underlay dialer: %v", underlayErr)
	}
	tlsKeyLogWriter, tlsKeyLogErr := keylog.Open(conf.DebugTLSLogFile)
	if tlsKeyLogErr != nil {
		_ = underlayDialer.Close()
		log.Fatalf("Create TLS key log: %v", tlsKeyLogErr)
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
	shutdown, cancelShutdown := context.WithCancel(context.Background())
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
		log.Fatalf("VPN protocol error: %v", err)
	}

	vpnClient, handle, err := provider.Connect(shutdown, &conf, ConnectDeps{
		Challenge:       hooks.Challenge,
		UnderlayDialer:  underlayDialer,
		TLSKeyLogWriter: tlsKeyLogWriter,
	})
	if err != nil {
		ok := handle.Finish(conf)
		if hooks.Complete != nil {
			hooks.Complete(handle.StopResult(conf, ok))
		}
		_ = underlayDialer.Close()
		if tlsKeyLogWriter != nil {
			_ = tlsKeyLogWriter.Close()
		}
		log.Fatalf("VPN client setup error: %s", err)
	}

	log.Printf("VPN client started")
	hook_func.RegisterTerminalFunc("CloseVPNClient", func(ctx context.Context) error {
		vpnClient.Close()
		return nil
	})
	hook_func.RegisterTerminalFunc("CloseUnderlayDialer", func(ctx context.Context) error {
		return underlayDialer.Close()
	})
	if tlsKeyLogWriter != nil {
		hook_func.RegisterTerminalFunc("CloseTLSKeyLog", func(ctx context.Context) error {
			return tlsKeyLogWriter.Close()
		})
	}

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

	stackFailed := func(err error) int {
		log.Printf("VPN stack setup failed: %v", err)
		hook_func.ExecTerminalFunc(context.Background())
		ok := handle.Finish(conf)
		if hooks.Complete != nil {
			hooks.Complete(handle.StopResult(conf, ok))
		}
		return 1
	}

	var vpnStack stack.Stack
	if conf.TCPTunnelMode {
		vpnStack, err = tcptunnel.NewStack(vpnClient)
		if err != nil {
			return stackFailed(fmt.Errorf("TCP Tunnel stack setup error: %w", err))
		}
	} else if conf.TUNMode {
		vpnTUNStack, err := tun.NewStack(vpnClient, conf.DNSHijack, conf.FakeIP, ipResources)
		if err != nil {
			return stackFailed(fmt.Errorf("Tun stack setup error, make sure you are root user : %w", err))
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
			return stackFailed(fmt.Errorf("gVisor stack setup error: %w", err))
		}
	}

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
		}
		vpnResolver.SetPermanentDNS(customDns.HostName, ipAddr)
		log.Printf("Add custom DNS: %s -> %s\n", customDns.HostName, customDns.IP)
	}
	localResolver := service.NewDnsServer(vpnResolver, []string{remoteDNSServer, conf.SecondaryDNSServer})
	vpnStack.SetupResolve(localResolver)
	vpnStack.SetupIPPool(vpnResolver.IPPool)

	go vpnStack.Run()

	vpnDialer := dial.NewDialer(vpnStack, vpnResolver, ipResources, conf.ProxyAll, conf.DialDirectProxy)
	vpnDialer.SetDirectDialer(underlayDialer.DialContext)

	if conf.DNSServerBind != "" {
		go service.ServeDNS(conf.DNSServerBind, localResolver)
	}
	if conf.TUNMode && conf.DNSHijack {
		clientIP, err := vpnClient.IP()
		if err != nil {
			log.Printf("Get client IP failed: %s", err)
		} else {
			go service.ServeDNS(clientIP.String()+":53", localResolver)
		}
	}

	if socksListener != nil {
		go service.NewSocks5Server(socksListener, vpnDialer, vpnResolver, conf.SocksUser, conf.SocksPasswd)()
	}

	if httpListener != nil {
		go service.NewHTTPProxyServer(httpListener, vpnDialer)()
	}

	if conf.ShadowsocksURL != "" {
		go service.ServeShadowsocks(vpnDialer, conf.ShadowsocksURL)
	}

	for _, portForwarding := range conf.PortForwardingList {
		switch portForwarding.NetworkType {
		case "tcp":
			go service.ServeTCPForwarding(vpnDialer.Dial, portForwarding.BindAddress, portForwarding.RemoteAddress)
		case "udp":
			go service.ServeUDPForwarding(vpnStack, portForwarding.BindAddress, portForwarding.RemoteAddress)
		default:
			log.Printf("Port forwarding: unknown network type %s. Aborting", portForwarding.NetworkType)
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
			cancelShutdown()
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

	log.Println("Shutdown sconnect ......")
	errs := hook_func.ExecTerminalFunc(context.Background())
	ok := handle.Finish(conf)
	result := handle.StopResult(conf, ok)
	if len(errs) > 0 {
		result = "error: local shutdown incomplete, check background.log. " + result
	}
	if hooks.Complete != nil {
		hooks.Complete(result)
	}
	if !ok {
		return 1
	}
	if errs != nil {
		for _, err := range errs {
			log.Printf("Shutdown sconnect failed: %s", err)
		}
	} else {
		log.Println("Shutdown sconnect success, Bye~")
	}
	return 0
}
