package easyconnect

import (
	"runtime"
	"testing"
)

func TestUserAgentMatchesPlatform(t *testing.T) {
	want := map[string]string{
		"darwin":  "EasyConnect_Mac",
		"windows": "EasyConnect_windows",
		"linux":   "EasyConnect_Linux_Ubuntu",
	}[runtime.GOOS]
	if want == "" {
		t.Skipf("no expected user agent for %s", runtime.GOOS)
	}
	if got := userAgent(); got != want {
		t.Fatalf("userAgent() = %q, want %q", got, want)
	}
}
