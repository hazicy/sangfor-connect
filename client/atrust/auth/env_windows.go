//go:build windows

package auth

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func platformOSVersion() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()

	major, _, errMajor := key.GetIntegerValue("CurrentMajorVersionNumber")
	minor, _, errMinor := key.GetIntegerValue("CurrentMinorVersionNumber")
	build, _, errBuild := key.GetStringValue("CurrentBuildNumber")
	if errMajor == nil && errMinor == nil && errBuild == nil && strings.TrimSpace(build) != "" {
		return fmt.Sprintf("%d.%d.%s", major, minor, strings.TrimSpace(build))
	}

	if ver, _, err := key.GetStringValue("CurrentVersion"); err == nil {
		return strings.TrimSpace(ver)
	}
	return ""
}
