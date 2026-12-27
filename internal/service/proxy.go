package service

import (
	"net"

	"github.com/hazicy/sangfor-connect/internal/log"
)

func warnUnauthenticatedProxy(protocol string, addr net.Addr) {
	if tcp, ok := addr.(*net.TCPAddr); ok && !tcp.IP.IsLoopback() {
		log.Warnf("%s proxy listening on %s without authentication. Restrict access to trusted clients or bind to loopback.", protocol, addr)
	}
}
