package atrust

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/internal/ipresource"
)

func TestStalledFrameWriteTimesOut(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := writeTunnelFrame(a, []byte("blocked"), 20*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write: %v", err)
	}
}

func TestNetworkChangeInterruptsRetryAndProbesActiveGroup(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	c.BestNodes = map[string]string{"down": "node:443"}
	probe := make(chan struct{}, 1)
	active := &l3TunnelConn{
		probeNow:          make(chan struct{}, 1),
		heartbeatInterval: time.Hour,
		closeCh:           make(chan struct{}),
		writeFrameHook: func(data []byte) error {
			if data[1] == cmdHeartbeatReq {
				probe <- struct{}{}
			}
			return nil
		},
	}
	active.heartbeatActivity.Store(heartbeatRead | heartbeatWrite)
	go active.heartbeatLoop()
	defer close(active.closeCh)
	dial := make(chan struct{}, 1)
	tunnel := &L3Tunnel{
		client:            c,
		conns:             map[string]*l3TunnelConn{"up": active},
		closeCh:           make(chan struct{}),
		reconnectInterval: time.Hour,
		connect: func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) {
			dial <- struct{}{}
			return nil, net.ErrClosed
		},
	}
	tunnel.startReconnect("down")
	tunnel.connsMu.Lock()
	call := tunnel.connecting["down"]
	tunnel.connsMu.Unlock()
	defer func() { close(tunnel.closeCh); <-call.done }()
	tunnel.networkChanged()
	for name, signal := range map[string]chan struct{}{"dial": dial, "probe": probe} {
		select {
		case <-signal:
		case <-time.After(time.Second):
			t.Fatalf("%s was not triggered", name)
		}
	}
}

func TestDNSRecoveryOnlyWaitsForMatchingGroup(t *testing.T) {
	server := net.IPv4(10, 0, 0, 53)
	call := &l3TunnelConnectCall{done: make(chan struct{}), conn: &l3TunnelConn{}}
	resource := client.IPResource{
		IPMin: server, IPMax: server, PortMin: 53, PortMax: 53,
		Protocol: "udp", NodeGroupID: "dns",
	}
	c := &Client{l3Tunnel: &L3Tunnel{
		resourceIndex: ipresource.New([]client.IPResource{resource}),
		connecting:    map[string]*l3TunnelConnectCall{"dns": call},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c.WaitForDNSRecovery(ctx, server) {
		t.Fatal("ignored cancellation")
	}
	close(call.done)
	if !c.WaitForDNSRecovery(context.Background(), server) || c.WaitForDNSRecovery(context.Background(), net.IPv4(10, 0, 0, 54)) {
		t.Fatal("wrong DNS group")
	}
}

func TestNodeChangeWakesOnlyAffectedRetries(t *testing.T) {
	changed := &l3TunnelConnectCall{wake: make(chan struct{}, 1)}
	same := &l3TunnelConnectCall{wake: make(chan struct{}, 1)}
	tunnel := &L3Tunnel{connecting: map[string]*l3TunnelConnectCall{"fallback": changed, "same": same}}
	tunnel.nodesChanged(map[string]string{"major": "a", "same": "c"}, map[string]string{"major": "b", "same": "c"}, "major")
	if len(changed.wake) != 1 || len(same.wake) != 0 {
		t.Fatal("incorrect retry wakeup")
	}
}

func TestPartialTunnelFrameReadTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer b.Close()
		conn := &l3TunnelConn{
			tlsConn: tls.Client(a, &tls.Config{}),
			reader:  bufio.NewReader(a),
			closeCh: make(chan struct{}),
		}
		go conn.readLoop()
		if _, err := b.Write([]byte{l3Version}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(29 * time.Second)
		synctest.Wait()
		select {
		case <-conn.closeCh:
			t.Fatal("premature timeout")
		default:
		}
		time.Sleep(time.Second)
		synctest.Wait()
		select {
		case <-conn.closeCh:
			if !strings.Contains(conn.closeReason, "timeout") {
				t.Fatal(conn.closeReason)
			}
		default:
			t.Fatal("incomplete frame did not time out")
		}
	})
}

func TestRepeatedDialFailuresRequestNodeProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newSessionTestClient()
		defer c.Close()
		c.BestNodes = map[string]string{"group": "node:443"}
		tunnel := &L3Tunnel{client: c, closeCh: make(chan struct{}), reconnectInterval: time.Second,
			connect: func(context.Context, string, *conntrackMgr) (*l3TunnelConn, error) { return nil, net.ErrClosed }}
		defer tunnel.Close()
		tunnel.startReconnect("group")
		for failures := 1; failures <= 2; failures++ {
			time.Sleep(time.Second)
			synctest.Wait()
			if len(c.probeNodes) != failures-1 {
				t.Fatalf("after %d failures got %d probe requests", failures, len(c.probeNodes))
			}
		}
	})
}

func TestNodeProbeCooldownAndPeriodicSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		requests := make(chan struct{}, 1)
		var count atomic.Int32
		go runNodeProbes(ctx, 5*time.Minute, requests, func(context.Context) { count.Add(1) })
		check := func(want int32) {
			t.Helper()
			synctest.Wait()
			if got := count.Load(); got != want {
				t.Fatalf("got %d checks, want %d", got, want)
			}
		}
		signalChange(requests)
		check(1)
		time.Sleep(59 * time.Second)
		signalChange(requests)
		check(1)
		time.Sleep(time.Second)
		signalChange(requests)
		check(2)
		time.Sleep(4 * time.Minute)
		check(2)
		time.Sleep(time.Minute)
		check(3)
		signalChange(requests)
		check(3)
	})
}

func TestNodeSwitchDuringDial(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	c.BestNodes = map[string]string{"major": "old"}
	c.MajorNodeGroup = "major"
	tunnel := &L3Tunnel{client: c, conns: make(map[string]*l3TunnelConn), closeCh: make(chan struct{}), reconnectInterval: time.Hour}
	c.l3Tunnel = tunnel
	var stale *l3TunnelConn
	var activated []string
	tunnel.connect = func(_ context.Context, addr string, m *conntrackMgr) (*l3TunnelConn, error) {
		conn := &l3TunnelConn{addr: addr, conntrackMgr: m, closeCh: make(chan struct{}),
			tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{})}
		conn.initialVIP = []net.IP{net.IPv4(10, 0, 0, 1)}
		conn.onVIP = func([]net.IP) { activated = append(activated, addr) }
		if addr == "old" {
			stale = conn
			c.applyNodeProbes(map[string]string{"major": "new"})
		}
		return conn, nil
	}
	conn, err := tunnel.getConn("fallback", nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn.addr != "new" {
		t.Fatalf("published stale node %q", conn.addr)
	}
	select {
	case <-stale.closeCh:
		if len(activated) != 1 || activated[0] != "new" {
			t.Fatalf("activated nodes: %v", activated)
		}
	default:
		t.Fatal("stale connection not closed")
	}
}

func TestPartialProbeKeepsHealthyGroup(t *testing.T) {
	c := newSessionTestClient()
	defer c.Close()
	c.MajorNodeGroup = "major"
	previous := map[string]string{"major": "old", "other": "healthy"}
	c.BestNodes = previous
	healthy := &l3TunnelConn{addr: "healthy", closeCh: make(chan struct{}),
		tlsConn: tls.Client(&trackingNetConn{closed: make(chan struct{})}, &tls.Config{})}
	c.l3Tunnel = &L3Tunnel{client: c, conns: map[string]*l3TunnelConn{"other": healthy}, closeCh: make(chan struct{})}
	c.applyNodeProbes(map[string]string{"major": "new"})
	if c.BestNodes["major"] != "new" || c.BestNodes["other"] != "healthy" || previous["major"] != "old" {
		t.Fatalf("old=%v new=%v", previous, c.BestNodes)
	}
	if c.l3Tunnel.conns["other"] != healthy {
		t.Fatal("missing probe result evicted healthy tunnel")
	}
}
