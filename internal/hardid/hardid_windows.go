//go:build windows

package hardid

import (
	"errors"
	"os"

	"golang.org/x/sys/windows/registry"
)

// collect is an approximation of the native Windows client. The upstream code
// combines a disk id, a motherboard id and a network adapter MAC; we use the
// machine GUID plus the first adapter MAC so the fingerprint stays stable.
func collect() (Info, error) {
	serial := platformSerial()
	if serial == "" {
		return Info{}, errors.New("hardid: cannot determine platform serial number")
	}

	return New(serial, firstMAC(), computerName()), nil
}

func platformSerial() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()

	value, _, err := key.GetStringValue("MachineGuid")
	if err != nil {
		return ""
	}

	return value
}

func computerName() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}

	return name
}
