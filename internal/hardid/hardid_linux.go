//go:build linux && !android

package hardid

import (
	"errors"
	"os"
	"strings"
)

// collect is an approximation of the native Linux client. The upstream code
// combines a disk id, a motherboard id and a network adapter MAC; we use the
// best available stand-ins so the resulting fingerprint is at least stable on a
// given machine.
func collect() (Info, error) {
	serial := platformSerial()
	if serial == "" {
		return Info{}, errors.New("hardid: cannot determine platform serial number")
	}

	return New(serial, firstMAC(), computerName()), nil
}

func platformSerial() string {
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

func computerName() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}

	return name
}
