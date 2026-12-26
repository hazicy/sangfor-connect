//go:build !darwin && !windows && !linux

package atrust

func platformOSPID() string {
	return ""
}

func platformOSInstallDate() string {
	return ""
}

func platformMACAddresses() []string {
	return collectInterfaceMACs()
}
