//go:build darwin

package underlay

import (
	"context"
	"os/exec"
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
