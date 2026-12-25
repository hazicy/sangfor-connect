//go:build android

package hardid

import (
	"net"
	"os"
	"os/exec"
	"strings"
)

// Android implementation, reverse engineered from EasyConnect 7.6.8.64
// (com.sangfor.vpn.client.service.auth.ab):
//
//	hid        = UPPER(MD5(TelephonyManager.getDeviceId()))   // IMEI
//	             UPPER(MD5(WifiInfo.getMacAddress()))        // IMEI 取不到时
//	hostname   = BASE64(Build.MODEL)                         // US-ASCII
//	macaddress = WifiInfo.getMacAddress() 或 "00-00-00-00-00-00"
//
// Unlike the desktop client, the Android client submits a *single* MD5 as "hid"
// instead of the 3-part value built by HardIDEncode.
//
// IMEI cannot be read from Go, so Android front ends should call
// SetDeviceInfo with the value obtained from TelephonyManager before logging in.
// Without it we fall back to the Wi-Fi MAC, which is exactly what the official
// client does when getDeviceId() returns null.

// androidFallbackMAC is what the official client ends up sending on Android 6+
// when both getDeviceId() and WifiInfo.getMacAddress() are unavailable: the
// platform returns this constant for the app's own Wi-Fi info.
const androidFallbackMAC = "02:00:00:00:00:00"

func collect() (Info, error) {
	deviceID := deviceOverride.deviceID
	if deviceID == "" {
		deviceID = androidWifiMAC()
	}
	if deviceID == "" {
		deviceID = androidProperty("ro.serialno")
	}
	if deviceID == "" {
		// Match the official client's behaviour on modern Android instead of
		// failing the whole auth/hid stage.
		deviceID = androidFallbackMAC
	}

	mac := deviceOverride.mac
	if mac == "" {
		mac = androidWifiMAC()
	}
	if mac == "" {
		mac = androidFallbackMAC
	}

	model := deviceOverride.model
	if model == "" {
		model = androidModel()
	}

	return newSingleHash(deviceID, model, mac), nil
}

// androidWifiMAC reads the hardware address of the Wi-Fi interface. Since
// Android 6.0 the Java API (WifiInfo.getMacAddress) only returns
// 02:00:00:00:00:00, so sysfs is used instead. The value keeps the
// "aa:bb:cc:dd:ee:ff" form used by the official client.
func androidWifiMAC() string {
	for _, name := range []string{"wlan0", "eth0"} {
		data, err := os.ReadFile("/sys/class/net/" + name + "/address")
		if err != nil {
			continue
		}
		if mac := strings.TrimSpace(string(data)); mac != "" && mac != "00:00:00:00:00:00" {
			return strings.ToLower(mac)
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) != 6 {
			continue
		}
		parts := make([]string, len(iface.HardwareAddr))
		for i, b := range iface.HardwareAddr {
			parts[i] = fmtHex(b)
		}
		return strings.Join(parts, ":")
	}

	return ""
}

func fmtHex(b byte) string {
	const digits = "0123456789abcdef"

	return string([]byte{digits[b>>4], digits[b&0x0f]})
}

// androidModel returns Build.MODEL, which the official client base64 encodes
// into the "hostname" field.
func androidModel() string {
	for _, prop := range []string{"ro.product.model", "ro.product.device"} {
		if value := androidProperty(prop); value != "" {
			return value
		}
	}

	if hostname, err := os.Hostname(); err == nil {
		return hostname
	}

	return ""
}

// androidProperty reads a system property through getprop.
func androidProperty(name string) string {
	out, err := exec.Command("/system/bin/getprop", name).Output()
	if err != nil {
		return ""
	}

	return strings.TrimSpace(string(out))
}
