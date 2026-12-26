package app

import (
	"context"
	"fmt"
	"net"
	"runtime"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/configs"
	"github.com/hazicy/sangfor-connect/dial"
	"github.com/hazicy/sangfor-connect/internal/hook_func"
	"github.com/hazicy/sangfor-connect/log"
	"github.com/hazicy/sangfor-connect/resolve"
	"github.com/hazicy/sangfor-connect/service"
	"github.com/hazicy/sangfor-connect/stack"
	"github.com/hazicy/sangfor-connect/stack/gvisor"
	"github.com/hazicy/sangfor-connect/stack/tcptunnel"
	"github.com/hazicy/sangfor-connect/stack/tun"
	"go4.org/netipx"
)

func startNetwork(shutdown context.Context, conf configs.Config, provider Provider, vpnClient client.Client, direct client.DialContextFunc, fail func(error)) error {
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

	vpnStack, err := newStack(conf, provider, vpnClient, ipResources, ipSet)
	if err != nil {
		return err
	}
	hijack := conf.TUNMode && conf.DNSHijack && !conf.TCPTunnelMode
	remoteDNSServer, secondaryDNSServer, useRemoteDNS := dnsServers(conf, vpnClient)
	if hijack && runtime.GOOS == "darwin" && (secondaryDNSServer == "" || secondaryDNSServer == "127.0.0.1") {
		return fmt.Errorf("set a secondary DNS server distinct from the local DNS listener")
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
	if t, ok := vpnStack.(*tun.Stack); ok {
		t.SetupResolve(localResolver)
		t.SetupIPPool(vpnResolver.IPPool)
	}

	if err := vpnStack.Start(fail); err != nil {
		return err
	}

	vpnDialer := dial.NewDialer(vpnStack, vpnResolver, ipResources, conf.ProxyAll, conf.DialDirectProxy)
	vpnDialer.SetDirectDialer(direct)

	if conf.DNSServerBind != "" {
		if err := service.StartDNS(conf.DNSServerBind, localResolver, fail); err != nil {
			return err
		}
	}
	if hijack {
		// macOS system DNS must remain reachable across virtual IP changes.
		host := "127.0.0.1"
		if runtime.GOOS != "darwin" {
			ip, err := vpnClient.IP()
			if err != nil {
				return err
			}
			host = ip.String()
		}
		addr := net.JoinHostPort(host, "53")
		if conf.DNSServerBind != addr && conf.DNSServerBind != ":53" && conf.DNSServerBind != "0.0.0.0:53" {
			if err := service.StartDNS(addr, localResolver, fail); err != nil {
				return err
			}
		}
	}
	if err := startProxies(conf, vpnDialer, vpnResolver, vpnStack, fail); err != nil {
		return err
	}
	if hijack && shutdown.Err() == nil {
		if err := hook_func.ConfigureDNS(); err != nil {
			return err
		}
	}
	if !conf.DisableKeepAlive {
		if conf.KeepAliveURL == "" && !useRemoteDNS {
			log.Println("Keep alive is disabled because remote DNS is disabled, and no KeepAliveURL is provided")
		} else {
			go service.KeepAlive(shutdown, vpnResolver, vpnDialer, conf.KeepAliveURL)
		}
	}
	return nil
}

func newStack(conf configs.Config, provider Provider, vpnClient client.Client, ipResources []client.IPResource, ipSet *netipx.IPSet) (stack.Runtime, error) {
	if conf.TCPTunnelMode {
		return tcptunnel.NewStack(vpnClient)
	}
	if !conf.TUNMode {
		return gvisor.NewStack(vpnClient)
	}

	vpnTUNStack, err := tun.NewStack(vpnClient, conf.DNSHijack, conf.FakeIP, ipResources)
	if err != nil {
		return nil, fmt.Errorf("Tun stack setup error, make sure you are root user : %w", err)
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

	return vpnTUNStack, nil
}

func startProxies(conf configs.Config, vpnDialer *dial.Dialer, vpnResolver *resolve.Resolver, vpnStack stack.Stack, fail func(error)) error {
	var err error
	if conf.SocksBind != "" {
		l, err := net.Listen("tcp", conf.SocksBind)
		if err != nil {
			return fmt.Errorf("SOCKS5: %w", err)
		}
		go service.NewSocks5Server(l, vpnDialer, vpnResolver, conf.SocksUser, conf.SocksPasswd)()
	}
	if conf.HTTPBind != "" {
		l, err := net.Listen("tcp", conf.HTTPBind)
		if err != nil {
			return fmt.Errorf("HTTP: %w", err)
		}
		go service.NewHTTPProxyServer(l, vpnDialer)()
	}
	if conf.ShadowsocksURL != "" {
		if err := service.StartShadowsocks(vpnDialer, conf.ShadowsocksURL); err != nil {
			return err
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
			return err
		}
	}
	return nil
}

func dnsServers(conf configs.Config, vpnClient client.Client) (string, string, bool) {
	useRemoteDNS := !conf.DisableRemoteDNS
	remoteDNSServer := conf.RemoteDNSServer

	if useRemoteDNS && remoteDNSServer == "auto" {
		var err error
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
		policyDNSServers, _ := vpnClient.DNSServers()
		secondaryDNSServer = "114.114.114.114"
		if len(policyDNSServers) > 1 {
			secondaryDNSServer = policyDNSServers[1]
			log.Printf("Use secondary DNS server %s provided by server", secondaryDNSServer)
		}
	}

	return remoteDNSServer, secondaryDNSServer, useRemoteDNS
}
