package atrust

import (
	"strings"
	"testing"
	"time"
)

func TestTunnelStatus(t *testing.T) {
	tunnel := &L3Tunnel{closeCh: make(chan struct{}), conns: map[string]*l3TunnelConn{}, connecting: map[string]*l3TunnelConnectCall{}}
	client := &Client{l3Tunnel: tunnel}
	check := func(parts ...string) {
		t.Helper()
		status := client.TunnelStatus()
		for _, part := range parts {
			if !strings.Contains(status, part) {
				t.Errorf("%q missing %q", status, part)
			}
		}
	}
	check("idle")
	tunnel.connecting["east"] = &l3TunnelConnectCall{}
	check("[east]: connecting")
	delete(tunnel.connecting, "east")
	conn := &l3TunnelConn{writeFrameHook: func([]byte) error { return nil }}
	tunnel.conns["east"] = conn
	conn.heartbeatTick(3)
	conn.metrics.received(false)
	if conn.metrics.rtt.Load() != 0 {
		t.Fatal("data packet measured as a heartbeat")
	}
	sent := time.Now().Add(-5 * time.Millisecond)
	conn.metrics.probe.Store(&sent)
	conn.metrics.received(true)
	check("[east]: connected", "Last received:", "heartbeat RTT:", "reconnects: 0")
	conn.heartbeatTick(3)
	check("awaiting heartbeat")
	delete(tunnel.conns, "east")
	tunnel.disconnected("east", conn, "heartbeat timeout")
	tunnel.connecting["east"] = &l3TunnelConnectCall{}
	tunnel.conns["west"] = &l3TunnelConn{}
	if state, _, _ := client.TunnelSummary(); state != "degraded" {
		t.Fatalf("multi-node state: %s", state)
	}
	check("[east]: reconnecting", "Last disconnect: heartbeat timeout", "Last received:", "[west]: connected")
	close(tunnel.closeCh)
	check("stopped")
}

func TestAmbiguousHeartbeatDoesNotUpdateRTT(t *testing.T) {
	conn := &l3TunnelConn{writeFrameHook: func([]byte) error { return nil }}
	conn.metrics.rtt.Store(int64(time.Millisecond))
	conn.heartbeatTick(3)
	conn.heartbeatTick(3)
	conn.metrics.received(true)
	if got := time.Duration(conn.metrics.rtt.Load()); got != time.Millisecond {
		t.Fatalf("ambiguous heartbeat changed RTT to %v", got)
	}
}
