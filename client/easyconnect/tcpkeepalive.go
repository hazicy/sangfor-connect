package easyconnect

import (
	"net"
	"time"
)

const (
	// Matches the official client, which sets SO_KEEPALIVE and a short
	// TCP_KEEPALIVE on its tunnel sockets ("SetKeepAliveFD" in svpnservice).
	tcpKeepAliveIdle     = 30 * time.Second
	tcpKeepAliveInterval = 10 * time.Second
)

// tuneTunnelSocket enables kernel-level keepalive so a peer that silently
// vanished (sleep, Wi-Fi re-association, NAT expiry) is detected without
// waiting for TCP's default 2-hour timeout. The probe is a zero-length ACK,
// so it neither carries protocol data nor risks the session.
func tuneTunnelSocket(conn net.Conn) {
	if wrapped, ok := conn.(interface{ Unwrap() net.Conn }); ok {
		conn = wrapped.Unwrap()
	}
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	if err := tcp.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable:   true,
		Idle:     tcpKeepAliveIdle,
		Interval: tcpKeepAliveInterval,
		Count:    3,
	}); err != nil {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(tcpKeepAliveIdle)
	}
	_ = tcp.SetNoDelay(true)
}
