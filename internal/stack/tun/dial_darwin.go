package tun

import (
	"context"
	"net"

	"github.com/hazicy/sangfor-connect/internal/resolve"
	"go4.org/netipx"
)

func (s *Stack) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if s.endpoint.client.CanUseTCPTunnel() && !resolve.TCPPrefersL3(ctx) {
		return s.endpoint.client.DialTCP(ctx, addr)
	}

	var d net.Dialer
	s.endpoint.configMu.RLock()
	if prefix, ok := netipx.FromStdIP(addr.IP); ok && s.endpoint.ipSet != nil && s.endpoint.ipSet.Contains(prefix) {
		d = *s.endpoint.tcpDialer
	}
	s.endpoint.configMu.RUnlock()
	return d.DialContext(ctx, "tcp4", addr.String())
}

func (s *Stack) DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error) {
	var d net.Dialer
	s.endpoint.configMu.RLock()
	if prefix, ok := netipx.FromStdIP(addr.IP); ok && s.endpoint.ipSet != nil && s.endpoint.ipSet.Contains(prefix) {
		d = *s.endpoint.udpDialer
	}
	s.endpoint.configMu.RUnlock()
	return d.DialContext(ctx, "udp4", addr.String())
}
