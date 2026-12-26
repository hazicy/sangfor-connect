package atrust

import (
	"crypto/md5"
	"encoding/hex"
	"net"
	"sort"
	"strings"
)

// calculateDeviceID mirrors aTrustCore's sangfor::generateDeviceId:
//
//	calcStr  = osPID + firstSorted(diskSNs) + firstSorted(macAddrs) + osInstallDate + "md5"
//	deviceID = UPPER(hex(MD5(calcStr)))
//
// In modern aTrust (DeviceId_1.0.0.3), disk_mark and mac_mark are empty;
// os_install_date is empty on macOS/Linux and formatted as "%Y/%m/%d, %H:%M:%S"
// from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallDate on Windows.
func calculateDeviceID(osPID string, diskSNs, macAddrs []string, osInstallDate string) string {
	var b strings.Builder
	b.WriteString(strings.TrimSpace(osPID))

	if len(diskSNs) > 0 {
		sorted := append([]string(nil), diskSNs...)
		sort.Strings(sorted)
		b.WriteString(sorted[0])
	}
	if len(macAddrs) > 0 {
		sorted := append([]string(nil), macAddrs...)
		sort.Strings(sorted)
		b.WriteString(sorted[0])
	}
	b.WriteString(strings.TrimSpace(osInstallDate))

	if b.Len() == 0 {
		return ""
	}
	b.WriteString("md5")
	sum := md5.Sum([]byte(b.String()))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// collectDeviceID computes the real hardware-based aTrust device ID for the
// current machine, falling back to a random 32-char lowercase hex ID only if
// the platform identifier cannot be read.
func collectDeviceID() string {
	if osPID := platformOSPID(); osPID != "" {
		if id := calculateDeviceID(osPID, nil, nil, platformOSInstallDate()); id != "" {
			return id
		}
	}
	return strings.ToLower(randHex(32))
}

// collectMACAddresses returns the real hardware MAC addresses of the current
// machine in lowercase colon-separated form (e.g. "aa:bb:cc:dd:ee:ff"),
// falling back to a single random MAC address only if none can be read.
func collectMACAddresses() []string {
	if macs := platformMACAddresses(); len(macs) > 0 {
		return macs
	}
	return []string{randMACAddress()}
}

func collectInterfaceMACs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}

	seen := make(map[string]struct{})
	var macs []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) != 6 {
			continue
		}
		if !isUsableHardwareMAC(iface.HardwareAddr) {
			continue
		}
		mac := strings.ToLower(iface.HardwareAddr.String())
		if _, ok := seen[mac]; ok {
			continue
		}
		seen[mac] = struct{}{}
		macs = append(macs, mac)
	}
	return macs
}

func isUsableHardwareMAC(hw net.HardwareAddr) bool {
	if len(hw) != 6 {
		return false
	}
	// Reject multicast (bit 0) and locally administered / randomized (bit 1).
	if hw[0]&0x01 != 0 || hw[0]&0x02 != 0 {
		return false
	}
	allZero := true
	allFF := true
	for _, b := range hw {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xff {
			allFF = false
		}
	}
	return !allZero && !allFF
}
