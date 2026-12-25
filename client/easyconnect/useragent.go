package easyconnect

import "runtime"

// userAgent returns the string the official EasyConnect client sends on the
// /por/*.csp portal requests for the current platform. The macOS value is
// confirmed by a capture of EasyConnect 7.6.7 (all eight portal requests used
// EasyConnect_Mac); the other two match the official builds' hardcoded UA.
func userAgent() string {
	switch runtime.GOOS {
	case "darwin":
		return "EasyConnect_Mac"
	case "windows":
		return "EasyConnect_windows"
	default:
		return "EasyConnect_Linux_Ubuntu"
	}
}
