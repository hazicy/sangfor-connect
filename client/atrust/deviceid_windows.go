//go:build windows

package atrust

import (
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
)

// platformOSPID reads Windows ProductId from
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion, matching
// aTrustCore.dll's sangfor::deviceInfo::windows::api::getOsPid.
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

// platformOSInstallDate reads Windows InstallDate (Unix timestamp DWORD) from
// HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion and formats it as
// "%Y/%m/%d, %H:%M:%S", matching sangfor::deviceInfo::windows::api::getSystemInstallDate.
func platformOSInstallDate() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()

	val, _, err := key.GetIntegerValue("InstallDate")
	if err != nil || val == 0 {
		return ""
	}
	return time.Unix(int64(val), 0).Format("2006/01/02, 15:04:05")
}

func platformMACAddresses() []string {
	return collectInterfaceMACs()
}
