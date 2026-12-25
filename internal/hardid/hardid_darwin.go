//go:build darwin

package hardid

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strings"
)

// platformSerialPattern extracts the platform serial number from
// `ioreg -rd1 -c IOPlatformExpertDevice`. The native client reads the
// IOPlatformExpertDevice "serial-number" property as a C string, which yields
// the same value as "IOPlatformSerialNumber".
var platformSerialPattern = regexp.MustCompile(`"IOPlatformSerialNumber"\s*=\s*"([^"]*)"`)

const ethernetAddressPrefix = "Ethernet Address: "

func collect() (Info, error) {
	serial, err := platformSerial()
	if err != nil {
		return Info{}, err
	}
	if serial == "" {
		return Info{}, errors.New("hardid: empty platform serial number")
	}

	return New(serial, networkMAC(), computerName()), nil
}

func platformSerial() (string, error) {
	out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return "", fmt.Errorf("hardid: read IOPlatformExpertDevice: %w", err)
	}

	match := platformSerialPattern.FindSubmatch(out)
	if match == nil {
		return "", errors.New("hardid: IOPlatformSerialNumber not found")
	}

	return string(match[1]), nil
}

// networkMAC mirrors GetMacAddress(): en0, en1 and en2 are probed in order.
//
// The native client reads the MAC through sysctl and gets the burned-in
// hardware address, while net.Interfaces() reports the effective address, which
// on modern macOS is the (rotating) private Wi-Fi address. To stay stable and
// match what EasyConnect already registered for this machine, the
// `networksetup` value is preferred and net.Interfaces() is only a fallback.
func networkMAC() string {
	for _, name := range []string{"en0", "en1", "en2"} {
		out, err := exec.Command("/usr/sbin/networksetup", "-getmacaddress", name).Output()
		if err != nil {
			continue
		}
		if mac := parseNetworkSetupMAC(string(out)); usableMAC(mac) {
			return mac
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}

	byName := make(map[string]net.Interface, len(ifaces))
	for _, iface := range ifaces {
		byName[iface.Name] = iface
	}

	for _, name := range []string{"en0", "en1", "en2"} {
		iface, ok := byName[name]
		if !ok || len(iface.HardwareAddr) != 6 {
			continue
		}

		mac := formatMAC(iface.HardwareAddr)
		if !usableMAC(mac) {
			continue
		}

		return mac
	}

	return ""
}

// formatMAC is provided by formatMAC in hardid.go.

func parseNetworkSetupMAC(out string) string {
	idx := strings.Index(out, ethernetAddressPrefix)
	if idx < 0 {
		return ""
	}

	mac := out[idx+len(ethernetAddressPrefix):]
	if end := strings.IndexAny(mac, " \t\r\n("); end >= 0 {
		mac = mac[:end]
	}

	// The native client rewrites every ":" to "-" so the MAC always uses the
	// "aa-bb-cc-dd-ee-ff" form, regardless of how it was obtained.
	mac = strings.ReplaceAll(strings.TrimSpace(mac), ":", "-")

	return strings.ToLower(mac)
}

// computerName mirrors getComputerName(): `scutil --get ComputerName` and the
// output is used verbatim, including the trailing newline.
func computerName() string {
	out, err := exec.Command("/usr/sbin/scutil", "--get", "ComputerName").Output()
	if err != nil {
		return ""
	}

	return string(out)
}
