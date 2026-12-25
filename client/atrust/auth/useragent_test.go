package auth

import (
	"strings"
	"testing"
)

func TestDefaultUserAgent(t *testing.T) {
	if got := defaultUserAgent("darwin"); !strings.Contains(got, "Macintosh") || !strings.Contains(got, "aTrustTray-Mac") {
		t.Fatalf("unexpected darwin UA: %s", got)
	}
	if got := defaultUserAgent("windows"); !strings.Contains(got, "Windows NT") || !strings.Contains(got, "aTrustTray-Windows") {
		t.Fatalf("unexpected windows UA: %s", got)
	}
	if got := defaultUserAgent("linux"); !strings.Contains(got, "Linux x86_64") || !strings.Contains(got, "aTrustTray-Linux") {
		t.Fatalf("unexpected linux UA: %s", got)
	}
}
