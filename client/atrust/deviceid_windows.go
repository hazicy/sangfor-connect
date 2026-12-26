//go:build windows

package atrust

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// platformOSPID reads Windows ProductId from
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion, matching
// libeaio_agentid.dll's Windows ospid collection.
func platformOSPID() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()

	value, _, err := key.GetStringValue("ProductId")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(value)
}

func platformMACAddresses() []string {
	return collectInterfaceMACs()
}
