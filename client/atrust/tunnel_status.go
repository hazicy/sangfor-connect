package atrust

import (
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hazicy/sangfor-connect/internal/log"
)

// Only the read loop records incoming frames. Status queries never probe the peer.
type tunnelMetrics struct {
	lastRX atomic.Int64
	probe  atomic.Pointer[time.Time]
	rtt    atomic.Int64
}

func (m *tunnelMetrics) received(heartbeat bool) {
	now := time.Now()
	m.lastRX.Store(now.Unix())
	if heartbeat {
		if sent := m.probe.Swap(nil); sent != nil {
			m.rtt.Store(int64(now.Sub(*sent)))
		}
	}
}

// Keep history across connections, under L3Tunnel.connsMu.
type tunnelHistory struct {
	downSince  time.Time
	reason     string
	reconnects int
	lastRX     int64
}

func (t *L3Tunnel) disconnected(group string, conn *l3TunnelConn, reason string) {
	if t.history == nil {
		t.history = make(map[string]tunnelHistory)
	}
	h := t.history[group]
	h.downSince = time.Now()
	h.reason = reason
	h.lastRX = max(h.lastRX, conn.metrics.lastRX.Load())
	t.history[group] = h
	log.Warnf("L3 tunnel %s disconnected: %s", group, reason)
}

// TunnelStatus reports each active node group independently.
func (c *Client) TunnelStatus() string {
	c.l3TunnelMu.Lock()
	t := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if t == nil {
		return ""
	}
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	select {
	case <-t.closeCh:
		return "L3 tunnel: stopped"
	default:
	}
	groups := make(map[string]string)
	for group := range t.history {
		groups[group] = "disconnected"
	}
	for group := range t.connecting {
		groups[group] = "connecting"
		if _, ok := t.history[group]; ok {
			groups[group] = "reconnecting"
		}
	}
	for group, conn := range t.conns {
		groups[group] = "connected"
		if atomic.LoadInt32(&conn.heartbeatMisses) > 1 {
			groups[group] = "awaiting heartbeat"
		}
	}
	if len(groups) == 0 {
		return "L3 tunnel: idle"
	}
	lines := make([]string, 0, len(groups))
	for group, state := range groups {
		h := t.history[group]
		line := fmt.Sprintf("L3 tunnel [%s]: %s | reconnects: %d", group, state, h.reconnects)
		if conn := t.conns[group]; conn != nil {
			h.lastRX = max(h.lastRX, conn.metrics.lastRX.Load())
			if rtt := conn.metrics.rtt.Load(); rtt > 0 {
				line += fmt.Sprintf("\n  Last heartbeat RTT: %.1f ms", float64(rtt)/1e6)
			}
		}
		if h.lastRX != 0 {
			line += "\n  Last received: " + time.Unix(h.lastRX, 0).Format("2006-01-02 15:04:05")
		}
		if h.reason != "" {
			line += "\n  Last disconnect: " + h.reason
		}
		lines = append(lines, line)
	}
	sort.Strings(lines)
	if ip, err := c.IP(); err == nil {
		lines = append(lines, "Virtual IP: "+ip.String())
	}
	return strings.Join(lines, "\n")
}
