//go:build darwin

package atrust

import (
	"net"
	"os/exec"
	"regexp"
	"strings"
)

var ioPlatformSerialPattern = regexp.MustCompile(`"IOPlatformSerialNumber"\s*=\s*"([^"]*)"`)

const darwinEthernetAddressPrefix = "Ethernet Address: "

// platformOSPID reads IOPlatformSerialNumber from IOPlatformExpertDevice,
// matching libeaio_agentid.dylib's macOS ospid collection.
func platformOSPID() string {
	out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	match := ioPlatformSerialPattern.FindSubmatch(out)
	if match == nil {
		return ""
	}
	return strings.TrimSpace(string(match[1]))
}

func platformOSInstallDate() string {
	return ""
}

func platformMACAddresses() []string {
	seen := make(map[string]struct{})
	var macs []string

	// Prefer burned-in hardware addresses from networksetup to avoid macOS
	// rotating private Wi-Fi addresses.
	for _, name := range []string{"en0", "en1", "en2"} {
		out, err := exec.Command("/usr/sbin/networksetup", "-getmacaddress", name).Output()
		if err != nil {
			continue
		}
		mac := parseDarwinNetworkSetupMAC(string(out))
		if mac == "" {
			continue
		}
		hw, err := net.ParseMAC(mac)
		if err != nil || !isUsableHardwareMAC(hw) {
			continue
		}
		norm := strings.ToLower(hw.String())
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			macs = append(macs, norm)
		}
	}

	if len(macs) > 0 {
		return macs
	}
	return collectInterfaceMACs()
}

func parseDarwinNetworkSetupMAC(out string) string {
	idx := strings.Index(out, darwinEthernetAddressPrefix)
	if idx < 0 {
		return ""
	}
	mac := out[idx+len(darwinEthernetAddressPrefix):]
	if end := strings.IndexAny(mac, " \t\r\n("); end >= 0 {
		mac = mac[:end]
	}
	return strings.TrimSpace(mac)
}
