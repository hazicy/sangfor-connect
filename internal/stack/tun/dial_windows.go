package tun

import (
	"context"
	"net"

	"github.com/hazicy/sangfor-connect/internal/resolve"
)

func (s *Stack) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	if s.endpoint.client.CanUseTCPTunnel() && !resolve.TCPPrefersL3(ctx) {
		return s.endpoint.client.DialTCP(ctx, addr)
	}

	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: s.endpoint.ip}}
	return d.DialContext(ctx, "tcp4", addr.String())
}

func (s *Stack) DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error) {
	d := net.Dialer{LocalAddr: &net.UDPAddr{IP: s.endpoint.ip}}
	return d.DialContext(ctx, "udp4", addr.String())
}
