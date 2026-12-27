package service

import (
	"bytes"
	"log"
	"net"
	"strings"
	"testing"

	"github.com/things-go/go-socks5"
)

func TestUnauthenticatedProxyWarning(t *testing.T) {
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)
	for ip, want := range map[string]bool{"127.0.0.1": false, "::1": false, "0.0.0.0": true, "::": true, "192.0.2.1": true} {
		buf.Reset()
		warnUnauthenticatedProxy("HTTP", &net.TCPAddr{IP: net.ParseIP(ip), Port: 1081})
		if strings.Contains(buf.String(), "without authentication") != want {
			t.Errorf("%s: %q", ip, buf.String())
		}
	}
}

func TestSocksAuthWarnings(t *testing.T) {
	var buf bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&buf)
	for _, tt := range []struct {
		ip, user, password string
		auth, warn         bool
	}{
		{"0.0.0.0", "user", "secret", true, false},
		{"0.0.0.0", "user", "", false, true},
		{"0.0.0.0", "", "secret", false, true},
		{"::", "", "", false, true},
		{"::1", "", "", false, false},
	} {
		buf.Reset()
		method := socksAuthMethod(&net.TCPAddr{IP: net.ParseIP(tt.ip), Port: 1080}, tt.user, tt.password)
		_, auth := method.(socks5.UserPassAuthenticator)
		_, anon := method.(socks5.NoAuthAuthenticator)
		if auth != tt.auth || anon == tt.auth || strings.Contains(buf.String(), "without authentication") != tt.warn {
			t.Errorf("%s: method %T, log %q", tt.ip, method, buf.String())
		}
	}
}
