// Package hardid reproduces the "HID" (hardware id / 硬件特征码) fingerprint
// that Sangfor EasyConnect computes for the gateway.
//
// Reverse engineered from EasyConnect 7.6.7 for macOS
// (ECAgent / CSClient, HardIdHandle.cpp). The native implementation does:
//
//	diskID   = UPPER(MD5(<IOPlatformExpertDevice "serial-number">))
//	macID    = UPPER(MD5(<network adapter mac>))          // "aa-bb-cc-dd-ee-ff"
//	deviceID = AddHardID(diskID, macID)                   // see addHardID
//	raw      = deviceID | mac | BASE64(computerName)
//	hid      = UPPER(MD5(deviceID))                        // 32 chars
//
// The gateway is then called with hid / macAddress / hostName
// (POST /por/login_hid.csp), and the browser flow additionally stores
// macAddress / hostName into the SSL_REMOTE_MAC and SSL_REMOTE_HOST cookies,
// which travel with every portal request.
//
// ECAgent's logged reply to the browser has the form:
//
//	{"hid":"<32-char upper hex>","hostName":"<base64>",
//	 "macAddress":"aa-bb-cc-dd-ee-ff"}
//
// which the portal posts verbatim to /por/login_hid.csp.
package hardid

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
)

// placeholderMAC is used by the native client when no adapter MAC is available.
const placeholderMAC = "00-00-00-00-00-00"

// noHostName is used by the native client when the computer name is unavailable.
const noHostName = "NOHOSTNAME"

// charTable is the native client's CharTable (__DATA of ECAgent).
const charTable = "0123456789ABCDEF"

// Info is the fingerprint the EasyConnect client reports to the gateway.
type Info struct {
	// HID is UPPER(MD5(DeviceID)) and is the value submitted as "hid" to
	// /por/login_hid.csp. The official macOS client reports exactly this 32
	// char value (see ECAgent's GETHARDID reply: {"hid":"AEE6...0F26"}).
	HID string `json:"hid"`
	// MAC is the value submitted as "macaddress" (placeholder when unknown).
	MAC string `json:"mac"`
	// HostName is the value submitted as "hostname" (base64 of the computer name).
	HostName string `json:"hostname"`
	// DeviceID is the intermediate combined id (32 upper case hex chars).
	DeviceID string `json:"device_id"`
	// Raw is the intermediate "<deviceID>|<mac>|<hostName>" string.
	Raw string `json:"raw"`
}

// Valid reports whether the fingerprint looks usable as a cache entry.
func (i Info) Valid() bool {
	return isHexUpper(i.DeviceID, 32) && isHexUpper(i.HID, 32) && i.MAC != "" && i.HostName != ""
}

// hasUsableMAC reports whether the fingerprint carries a real adapter MAC
// rather than the native client's placeholder.
func (i Info) hasUsableMAC() bool {
	return i.MAC != "" && i.MAC != placeholderMAC
}

// New computes the fingerprint from the platform components.
// serial is the platform serial number, mac is the network adapter MAC
// (preferably in the native "aa-bb-cc-dd-ee-ff" form) and computerName is the
// human readable computer name exactly as reported by the OS.
func New(serial, mac, computerName string) Info {
	deviceID := md5Hex(serial)
	if mac != "" {
		if combined := addHardID(deviceID, md5Hex(mac)); combined != "" {
			deviceID = combined
		}
	}

	name := computerName
	if name == "" {
		name = noHostName
	}

	macField := mac
	if macField == "" {
		macField = placeholderMAC
	}

	hostName := base64.StdEncoding.EncodeToString([]byte(name))

	return Info{
		HID:      md5Hex(deviceID),
		MAC:      macField,
		HostName: hostName,
		DeviceID: deviceID,
		Raw:      deviceID + "|" + macField + "|" + hostName,
	}
}

// Collect computes the fingerprint of the current machine.
func Collect() (Info, error) {
	deviceMu.Lock()
	defer deviceMu.Unlock()

	return collect()
}

// SetDeviceInfo injects platform identifiers that cannot be read from Go (for
// example the Android IMEI, which needs a Java TelephonyManager). It must be
// called before the first Collect on the same process.
func SetDeviceInfo(deviceID, model, mac string) {
	deviceMu.Lock()
	defer deviceMu.Unlock()

	deviceOverride.deviceID = deviceID
	deviceOverride.model = model
	deviceOverride.mac = mac
}

var (
	deviceMu       sync.Mutex
	deviceOverride struct {
		deviceID string
		model    string
		mac      string
	}
)

// newSingleHash builds the fingerprint used by the Android client, where the
// gateway expects a single MD5 of the device identifier instead of the three
// part value used on desktop platforms.
func newSingleHash(deviceID, model, mac string) Info {
	if mac == "" {
		mac = placeholderMAC
	}

	hid := md5Hex(deviceID)

	return Info{
		HID:      hid,
		MAC:      mac,
		HostName: base64.StdEncoding.EncodeToString([]byte(model)),
		DeviceID: deviceID,
		Raw:      deviceID + "|" + mac + "|" + base64.StdEncoding.EncodeToString([]byte(model)),
	}
}

// md5Hex mirrors the native Hex(MD5(...)) helper, which emits upper case hex.
func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// formatMAC renders a MAC the way the native client does: "aa-bb-cc-dd-ee-ff".
func formatMAC(hw net.HardwareAddr) string {
	parts := make([]string, len(hw))
	for i, b := range hw {
		parts[i] = fmt.Sprintf("%02x", b)
	}

	return strings.Join(parts, "-")
}

// usableMAC reports whether mac is a real adapter address. The native client
// rejects locally administered (randomised Wi-Fi) and multicast addresses; on
// macOS it observed 82-ef-89-20-31-8d from sysctl and fell back to the
// networksetup value. Keeping the same rule stops the fingerprint from drifting
// when macOS rotates its private Wi-Fi address.
func usableMAC(mac string) bool {
	s := strings.ReplaceAll(strings.ToLower(mac), ":", "-")
	parts := strings.Split(s, "-")
	if len(parts) != 6 {
		return false
	}

	var first byte
	for i, part := range parts {
		if len(part) != 2 {
			return false
		}
		value, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return false
		}
		if i == 0 {
			first = byte(value)
		}
	}

	if first&0x01 != 0 || first&0x02 != 0 {
		return false
	}
	if s == placeholderMAC || s == "ff-ff-ff-ff-ff-ff" {
		return false
	}

	return true
}

// firstMAC returns the first non-loopback interface MAC with a usable address,
// used by the non-macOS implementations where there is no fixed enX naming.
func firstMAC() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) != 6 {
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

func isHexUpper(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// addHardID mirrors AddHardId(): two 32 char hex ids are mixed digit by digit.
//
// The native code takes the signed char value of each ASCII digit modulo 16,
// sums both, takes modulo 16 again and looks the result up in CharTable. Because
// only ASCII is involved (never negative as int8), plain byte arithmetic is
// equivalent. Note that "a".."f" map to 1..6 just like "A".."F", by design.
func addHardID(a, b string) string {
	if len(a) != 32 || len(b) != 32 {
		return ""
	}

	out := make([]byte, 32)
	for i := 0; i < 32; i++ {
		idx := (int(a[i])%16 + int(b[i])%16) % 16
		out[i] = charTable[idx]
	}

	return string(out)
}
