//go:build !darwin && !windows && !linux

package auth

func platformOSVersion() string {
	return ""
}
