//go:build linux

package atrust

import (
	"os"
	"strings"
)

func platformOSPID() string {
	for _, path := range []string{
		"/sys/class/dmi/id/product_uuid",
		"/sys/class/dmi/id/board_serial",
		"/sys/class/dmi/id/product_serial",
		"/etc/machine-id",
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if value := strings.TrimSpace(string(data)); value != "" {
			return value
		}
	}
	return ""
}

func platformOSInstallDate() string {
	return ""
}

func platformMACAddresses() []string {
	return collectInterfaceMACs()
}
