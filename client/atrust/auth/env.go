package auth

import (
	"net"
	"os"
	"runtime"
)

func clientVersion(goos string) string {
	switch goos {
	case "windows":
		return "2.5.16.20"
	default:
		return "2.7.10.18"
	}
}

func reportEnvOSFamily(goos string) string {
	switch goos {
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	default:
		return goos
	}
}

func reportEnvOSArch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "386":
		return "x86"
	default:
		return goarch
	}
}

func collectClientIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	seen := make(map[string]struct{})
	var ips []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			ip4 := ip.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			s := ip4.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				ips = append(ips, s)
			}
		}
	}
	return ips
}

func buildReportEnvEndpoint(deviceID string, macAddresses []string) map[string]interface{} {
	osInfo := map[string]interface{}{
		"family": reportEnvOSFamily(runtime.GOOS),
		"arch":   reportEnvOSArch(runtime.GOARCH),
	}
	if hostName, err := os.Hostname(); err == nil && hostName != "" {
		osInfo["hostname"] = hostName
	}
	if osVer := platformOSVersion(); osVer != "" {
		osInfo["version"] = osVer
	}

	endpoint := map[string]interface{}{
		"device_id": deviceID,
		"device": map[string]interface{}{
			"type": "pc",
		},
		"os": osInfo,
		"atrust_client": map[string]interface{}{
			"version": clientVersion(runtime.GOOS),
		},
		"mac_addresses": macAddresses,
	}
	if ips := collectClientIPs(); len(ips) > 0 {
		endpoint["client_ips"] = ips
	}
	return endpoint
}
