//go:build darwin

package auth

import (
	"os/exec"
	"strings"
)

func platformOSVersion() string {
	out, err := exec.Command("/usr/bin/sw_vers", "-productVersion").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
