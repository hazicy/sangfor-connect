package underlay

import (
	"context"
	"net"
	"sync/atomic"
)

// Meter wraps only the VPN client's sockets. Direct proxy traffic uses Dialer itself.
type Meter struct {
	*Dialer
	Download, Upload atomic.Uint64
}

func (m *Meter) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := m.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &meteredConn{c, m}, nil
}

type meteredConn struct {
	net.Conn
	meter *Meter
}

func (c *meteredConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.meter.Download.Add(uint64(n))
	return n, err
}

func (c *meteredConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.meter.Upload.Add(uint64(n))
	return n, err
}

func (c *meteredConn) Unwrap() net.Conn { return c.Conn }
