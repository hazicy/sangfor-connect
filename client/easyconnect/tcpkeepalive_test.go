package easyconnect

import (
	"net"
	"testing"
)

func TestTuneTunnelSocketAcceptsNonTCP(t *testing.T) {
	// Wrapped/non-TCP connections must be ignored, not panic.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	tuneTunnelSocket(a)
}
