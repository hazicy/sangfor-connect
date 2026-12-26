//go:build darwin

package underlay

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"time"
)

func detectInterfaceDNSServers(interfaceName string) []string {
	if interfaceName == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	out, err := exec.CommandContext(ctx, "ipconfig", "getoption", interfaceName, "domain_name_server").Output()
	if err != nil {
		return nil
	}
	return parseInterfaceDNSServers(string(out))
}

func parseInterfaceDNSServers(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ','
	})
	servers := make([]string, 0, len(fields))
	seen := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		ip := net.ParseIP(strings.TrimSpace(field))
		if ip == nil || ip.IsLoopback() || isFakeIP(ip) {
			continue
		}
		server := net.JoinHostPort(ip.String(), "53")
		if _, ok := seen[server]; ok {
			continue
		}
		seen[server] = struct{}{}
		servers = append(servers, server)
	}
	return servers
}
