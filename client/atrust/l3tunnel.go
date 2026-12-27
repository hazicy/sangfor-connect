package atrust

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/client/atrust/auth"
	"github.com/hazicy/sangfor-connect/internal/ipresource"
	"github.com/hazicy/sangfor-connect/internal/log"
)

var errNodeChanged = errors.New("node changed during dial")

type L3Tunnel struct {
	client *Client

	ip net.IP

	resourceIndex *ipresource.Index

	conns             map[string]*l3TunnelConn
	connsMu           sync.Mutex
	history           map[string]tunnelHistory
	connecting        map[string]*l3TunnelConnectCall
	conntrackMgrs     map[string]*conntrackMgr
	connect           func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error)
	reconnectInterval time.Duration

	vipMu   sync.Mutex
	vipList []net.IP

	dataChan  chan []byte
	closeCh   chan struct{}
	closeOnce sync.Once
}

type l3TunnelConnectCall struct {
	done chan struct{}
	wake chan struct{}
	conn *l3TunnelConn
	err  error
}

const (
	defaultReconnectInterval = 5 * time.Second
	tunnelDialTimeout        = 10 * time.Second
)

func NewL3Tunnel(aTrustClient *Client) (*L3Tunnel, error) {
	t := &L3Tunnel{
		client:            aTrustClient,
		conns:             make(map[string]*l3TunnelConn),
		connecting:        make(map[string]*l3TunnelConnectCall),
		conntrackMgrs:     make(map[string]*conntrackMgr),
		reconnectInterval: defaultReconnectInterval,
		dataChan:          make(chan []byte, 4096),
		closeCh:           make(chan struct{}),
	}
	t.connect = func(ctx context.Context, addr string, conntrackMgr *conntrackMgr) (*l3TunnelConn, error) {
		info := clientInfo{
			onInvalid:    aTrustClient.invalidateSession,
			sidProvider:  aTrustClient.sessionSID,
			deviceID:     aTrustClient.DeviceID,
			connectionID: aTrustClient.ConnectionID,
			username:     aTrustClient.Username,
		}
		dialTLS := func(ctx context.Context, network, address string, config *tls.Config) (*tls.Conn, error) {
			return dialTLSContext(ctx, aTrustClient.underlayDialer, network, address, tlsConfig(config, aTrustClient.tlsKeyLogWriter))
		}
		return newL3TunnelConn(ctx, dialTLS, addr, info, aTrustClient.SignKey, conntrackMgr, t.updateVIP)
	}

	ipResources, err := aTrustClient.IPResources()
	if ipResources == nil {
		ipResources = []client.IPResource{}
	}
	t.resourceIndex = ipresource.New(ipResources)

	ip, err := aTrustClient.IP()
	if err != nil {
		return nil, fmt.Errorf("failed to get client IP: %v", err)
	}
	t.ip = ip

	return t, nil
}

func (t *L3Tunnel) updateVIP(ips []net.IP) {
	updated := make([]net.IP, 0, len(ips))
	var ipv4 net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		copyOfIP := append(net.IP(nil), ip...)
		updated = append(updated, copyOfIP)
		if ipv4 == nil && ip.To4() != nil {
			ipv4 = append(net.IP(nil), ip.To4()...)
		}
	}
	t.vipMu.Lock()
	changed := ipv4 != nil && !t.ip.Equal(ipv4)
	t.vipList = updated
	t.vipMu.Unlock()
	if changed && t.client != nil {
		if err := t.client.applyIPUpdate(ipv4); err != nil {
			log.Warnf("Failed to apply updated l3-tunnel virtual IP %s: %v", ipv4, err)
			return
		}
		t.vipMu.Lock()
		t.ip = append(net.IP(nil), ipv4...)
		t.vipMu.Unlock()
		t.client.setIP(ipv4)
		if t.client.underlayDialer != nil {
			t.client.underlayDialer.ExcludeIP(ipv4)
		}
		log.Printf("Updated l3-tunnel virtual IP: %s", ipv4)
	}
}

func (t *L3Tunnel) Close() {
	t.closeOnce.Do(func() {
		if t.closeCh != nil {
			close(t.closeCh)
		}
		t.connsMu.Lock()
		conns := make([]*l3TunnelConn, 0, len(t.conns))
		for _, conn := range t.conns {
			conns = append(conns, conn)
		}
		conntrackMgrs := make([]*conntrackMgr, 0, len(t.conntrackMgrs))
		for _, conntrackMgr := range t.conntrackMgrs {
			conntrackMgrs = append(conntrackMgrs, conntrackMgr)
		}
		t.conns = make(map[string]*l3TunnelConn)
		t.conntrackMgrs = make(map[string]*conntrackMgr)
		t.connsMu.Unlock()

		for _, conn := range conns {
			_ = conn.Close()
		}
		for _, conntrackMgr := range conntrackMgrs {
			conntrackMgr.close()
		}
	})
}

func (t *L3Tunnel) getConn(nodeGroupID string, closed <-chan struct{}) (*l3TunnelConn, error) {
	t.connsMu.Lock()
	if conn := t.conns[nodeGroupID]; conn != nil {
		t.connsMu.Unlock()
		return conn, nil
	}
	call := t.connectLocked(nodeGroupID, true)
	t.connsMu.Unlock()
	// Bound the writer, not the shared reconnect loop.
	select {
	case <-call.done:
		return call.conn, call.err
	case <-closed:
		return nil, net.ErrClosed
	case <-t.closeCh:
		return nil, net.ErrClosed
	case <-time.After(tunnelDialTimeout):
		return nil, context.DeadlineExceeded
	}
}

// connectLocked shares one dial and retry loop per node group. Caller holds connsMu.
func (t *L3Tunnel) connectLocked(group string, immediate bool) *l3TunnelConnectCall {
	if call := t.connecting[group]; call != nil {
		return call
	}
	if t.connecting == nil {
		t.connecting = make(map[string]*l3TunnelConnectCall)
	}
	call := &l3TunnelConnectCall{done: make(chan struct{}), wake: make(chan struct{}, 1)}
	t.connecting[group] = call
	go t.connectWithRetry(group, call, immediate)
	return call
}

func (t *L3Tunnel) connectConn(nodeGroupID string, call *l3TunnelConnectCall) error {
	t.client.BestNodesRWMutex.RLock()
	addr := nodeAddress(t.client.BestNodes, nodeGroupID, t.client.MajorNodeGroup)
	t.client.BestNodesRWMutex.RUnlock()
	if addr == "" {
		return fmt.Errorf("no available node for group %s", nodeGroupID)
	}
	ctx, cancel := context.WithTimeout(t.client.lifecycleCtx, tunnelDialTimeout)
	defer cancel()
	mgr, err := t.getConntrackMgr(nodeGroupID)
	if err != nil {
		return err
	}
	conn, err := t.connect(ctx, addr, mgr)
	if err != nil {
		return err
	}

	// Keep selection stable between validation and publication, never during dialing.
	t.client.BestNodesRWMutex.RLock()
	if addr != nodeAddress(t.client.BestNodes, nodeGroupID, t.client.MajorNodeGroup) {
		t.client.BestNodesRWMutex.RUnlock()
		_ = conn.Close()
		return errNodeChanged
	}
	defer t.client.BestNodesRWMutex.RUnlock()
	// Applying the initial virtual IP may call into the network stack.
	// Do not hold connsMu across that callback.
	select {
	case <-t.closeCh:
	default:
		conn.start()
	}
	t.finishConnect(nodeGroupID, call, conn, nil)
	return nil
}

func (t *L3Tunnel) getConntrackMgr(nodeGroupID string) (*conntrackMgr, error) {
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	select {
	case <-t.closeCh:
		return nil, net.ErrClosed
	default:
	}
	if t.conntrackMgrs == nil {
		t.conntrackMgrs = make(map[string]*conntrackMgr)
	}
	if manager := t.conntrackMgrs[nodeGroupID]; manager != nil {
		return manager, nil
	}
	manager := newConntrackMgr()
	t.conntrackMgrs[nodeGroupID] = manager
	return manager, nil
}

func (t *L3Tunnel) evictConn(nodeGroupID string, conn *l3TunnelConn) {
	t.connsMu.Lock()
	removed := false
	if existing := t.conns[nodeGroupID]; existing == conn {
		delete(t.conns, nodeGroupID)
		reason := "connection closed"
		select {
		case <-conn.closeCh:
			reason = conn.closeReason
		default:
		}
		t.disconnected(nodeGroupID, conn, reason)
		removed = true
	}
	t.connsMu.Unlock()
	if removed {
		_ = conn.Close()
	}
}

func (t *L3Tunnel) nodesChanged(previous, bestNodes map[string]string, majorNodeGroup string) {
	t.connsMu.Lock()
	for group, call := range t.connecting {
		addr := nodeAddress(bestNodes, group, majorNodeGroup)
		if addr != "" && addr != nodeAddress(previous, group, majorNodeGroup) {
			signalChange(call.wake)
		}
	}
	var stale []*l3TunnelConn
	for group, conn := range t.conns {
		addr := nodeAddress(bestNodes, group, majorNodeGroup)
		if addr != "" && conn.addr != addr {
			delete(t.conns, group)
			t.disconnected(group, conn, "node changed")
			stale = append(stale, conn)
			if t.connect != nil {
				t.connectLocked(group, true)
			}
		}
	}
	t.connsMu.Unlock()

	for _, conn := range stale {
		log.DebugPrintf("l3-tunnel best node changed, closing stale connection to %s", conn.addr)
		_ = conn.Close()
	}
}

func (t *L3Tunnel) forwardFromConn(nodeGroupID string, conn *l3TunnelConn) {
forward:
	for {
		pkt, err := conn.ReadPacket()
		if err != nil {
			break
		}
		logPacket("recv", pkt)
		select {
		case t.dataChan <- pkt:
		case <-t.closeCh:
			return
		case <-conn.closeCh:
			break forward
		}
	}
	t.evictConn(nodeGroupID, conn)
	t.startReconnect(nodeGroupID)
}

func (t *L3Tunnel) startReconnect(nodeGroupID string) {
	if t.client == nil || t.connect == nil {
		return
	}
	select {
	case <-t.closeCh:
		return
	default:
	}
	t.connsMu.Lock()
	if t.conns[nodeGroupID] == nil {
		t.connectLocked(nodeGroupID, false)
	}
	t.connsMu.Unlock()
}

// A buffered signal also covers the transition from a failed dial to a retry wait.
func (t *L3Tunnel) networkChanged() {
	t.connsMu.Lock()
	defer t.connsMu.Unlock()
	for _, call := range t.connecting {
		signalChange(call.wake)
	}
	for _, conn := range t.conns {
		signalChange(conn.probeNow)
	}
}

func signalChange(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (t *L3Tunnel) connectWithRetry(nodeGroupID string, call *l3TunnelConnectCall, immediate bool) {
	interval := t.reconnectInterval
	if interval <= 0 {
		interval = defaultReconnectInterval
	}
	failures := 0
	for {
		if !immediate {
			timer := time.NewTimer(interval)
			select {
			case <-timer.C:
			case <-call.wake:
				timer.Stop()
			case <-t.closeCh:
				timer.Stop()
				t.finishConnect(nodeGroupID, call, nil, net.ErrClosed)
				return
			}
		}
		err := t.connectConn(nodeGroupID, call)
		if err == nil {
			return
		}
		if errors.Is(err, auth.ErrSessionInvalid) {
			t.finishConnect(nodeGroupID, call, nil, err)
			t.client.invalidateSession(err)
			return
		}
		immediate = false
		if err == errNodeChanged {
			failures = 0
			signalChange(call.wake)
			continue
		}
		failures++
		if failures >= 2 {
			signalChange(t.client.probeNodes)
		}
		log.DebugPrintf("l3-tunnel connect attempt %d failed for group %s: %v", failures, nodeGroupID, err)
	}
}

func (t *L3Tunnel) finishConnect(nodeGroupID string, call *l3TunnelConnectCall, conn *l3TunnelConn, err error) {
	t.connsMu.Lock()
	if t.connecting[nodeGroupID] != call {
		t.connsMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	delete(t.connecting, nodeGroupID)
	if err == nil {
		select {
		case <-t.closeCh:
			err = net.ErrClosed
		default:
			t.conns[nodeGroupID] = conn
			if h, ok := t.history[nodeGroupID]; ok {
				h.reconnects++
				log.Printf("L3 tunnel %s reconnected in %s (total %d)", nodeGroupID, time.Since(h.downSince).Round(time.Millisecond), h.reconnects)
				t.history[nodeGroupID] = h
			}
		}
	}
	call.conn = conn
	call.err = err
	close(call.done)
	t.connsMu.Unlock()
	if err != nil && conn != nil {
		_ = conn.Close()
	} else if err == nil {
		go t.forwardFromConn(nodeGroupID, conn)
	}
}

// WaitForDNSRecovery waits only for an existing connection attempt for the DNS node.
func (c *Client) WaitForDNSRecovery(ctx context.Context, server net.IP) bool {
	c.l3TunnelMu.Lock()
	t := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if t == nil {
		return false
	}
	resource, ok := matchL3IPResource(t.resourceIndex, server, "udp", 53)
	if !ok {
		return false
	}
	t.connsMu.Lock()
	call := t.connecting[resource.NodeGroupID]
	t.connsMu.Unlock()
	if call == nil {
		return false
	}
	select {
	case <-call.done:
		return call.err == nil && call.conn != nil
	case <-ctx.Done():
		return false
	case <-t.closeCh:
		return false
	}
}
