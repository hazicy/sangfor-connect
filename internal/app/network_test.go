package app

import (
	"errors"
	"net"
	"testing"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/internal/config"
)

type dnsClient struct {
	client.Client
	servers []string
}

func (c dnsClient) DNSServer() (string, error) {
	if len(c.servers) == 0 {
		return "", errors.New("no remote DNS")
	}
	return c.servers[0], nil
}

func (c dnsClient) DNSServers() ([]string, error) { return c.servers, nil }

func TestDNSServers(t *testing.T) {
	auto := config.Config{RemoteDNSServer: "auto", SecondaryDNSServer: "auto"}
	for _, tt := range []struct {
		name               string
		conf               config.Config
		client             client.Client
		primary, secondary string
		enabled            bool
	}{
		{"policy", auto, dnsClient{servers: []string{"192.0.2.1", "192.0.2.2"}}, "192.0.2.1", "192.0.2.2", true},
		{"missing", auto, dnsClient{}, "10.10.0.21", "114.114.114.114", false},
		{"explicit", config.Config{RemoteDNSServer: "192.0.2.3", SecondaryDNSServer: "192.0.2.4"}, nil, "192.0.2.3", "192.0.2.4", true},
		{"disabled", config.Config{DisableRemoteDNS: true, RemoteDNSServer: "auto"}, nil, "auto", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, s, enabled := dnsServers(tt.conf, tt.client)
			if p != tt.primary || s != tt.secondary || enabled != tt.enabled {
				t.Fatalf("DNS settings = (%q, %q, %v)", p, s, enabled)
			}
		})
	}
}

func TestIPv4ProxyWildcard(t *testing.T) {
	l, err := listenProxy("0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if l.Addr().(*net.TCPAddr).IP.To4() == nil {
		t.Fatalf("unexpected listener %s", l.Addr())
	}
}
