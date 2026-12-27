package easyconnect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	tls "github.com/refraction-networking/utls"
)

func testPacketConn(t *testing.T) *tls.UConn {
	raw, peer := net.Pipe()
	t.Cleanup(func() { raw.Close(); peer.Close() })
	return tls.UClient(raw, &tls.Config{}, tls.HelloGolang)
}

func TestSendRecoveryHasOneOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		old, next := testPacketConn(t), testPacketConn(t)
		release := make(chan struct{})
		var calls atomic.Int32
		c := &L3Conn{owner: &Client{}, send: packetStream{conn: old, recovery: ctx, state: func(string) {}, open: func() (*tls.UConn, error) {
			calls.Add(1)
			<-release
			return next, nil
		}}}
		c.resetStreams()
		synctest.Wait()
		for range 10 {
			go c.resetStreams()
		}
		synctest.Wait()
		if _, err := c.Write([]byte{1}); !errors.Is(err, ErrTunnelUnavailable) {
			t.Errorf("write during recovery: %v", err)
		}
		close(release)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatalf("send opens: %d", calls.Load())
		}
		if c.send.reset(old) || c.send.conn != next {
			t.Fatal("late write failure removed replacement")
		}
	})
}

func TestIPUpdateRetriesAfterStackFailure(t *testing.T) {
	c := NewClient(Options{})
	defer c.Close()
	old, next := net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}
	if err := c.applyIP(old); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	c.SetIPUpdateHandler(func(ip net.IP) error {
		attempts++
		if current, _ := c.IP(); !current.Equal(old) || !ip.Equal(next) {
			t.Fatalf("update %v -> %v", current, ip)
		}
		if attempts == 1 {
			return io.ErrClosedPipe
		}
		return nil
	})
	if err := c.applyIP(next); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if ip, _ := c.IP(); !ip.Equal(old) || !bytes.Equal(c.snapshotIPReverse(), []byte{1, 0, 0, 10}) {
		t.Fatal("failed IP update was published")
	}
	if err := c.applyIP(next); err != nil {
		t.Fatal(err)
	}
	if ip, _ := c.IP(); attempts != 2 || !ip.Equal(next) || !bytes.Equal(c.snapshotIPReverse(), []byte{2, 0, 0, 10}) {
		t.Fatal("retry did not publish new IP")
	}
}

func TestInitialStreamsReadyTogether(t *testing.T) {
	for _, failure := range []error{nil, io.EOF} {
		c := NewClient(Options{TunnelState: func(string) {}})
		defer c.Close()
		send := testPacketConn(t)
		conn, err := c.openL3Conn(func() (*tls.UConn, error) { return send, nil }, func() (*tls.UConn, error) {
			if c.TunnelStatus() != "starting" || len(c.l3Conns) != 0 {
				t.Fatal("published before receive handshake")
			}
			if failure != nil {
				return nil, failure
			}
			return testPacketConn(t), nil
		})
		if failure != nil {
			if !errors.Is(err, failure) || conn != nil || len(c.l3Conns) != 0 || c.TunnelStatus() == "connected" {
				t.Fatal("failed connection published")
			}
			if err := send.SetDeadline(time.Now()); err == nil {
				t.Fatal("send stream leaked")
			}
			continue
		}
		if err != nil || c.TunnelStatus() != "connected" || len(c.l3Conns) != 1 {
			t.Fatalf("startup: %v, %s", err, c.TunnelStatus())
		}
		conn.Close()
	}
}

type stalledPacketDialer struct{}

func (stalledPacketDialer) ExcludeIP(net.IP) {}
func (stalledPacketDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestInitialDialBoundedAndCancelable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, want := range []error{context.DeadlineExceeded, context.Canceled} {
			c := NewClient(Options{UnderlayDialer: stalledPacketDialer{}, TunnelState: func(string) {}})
			c.token = new([48]byte)
			if want == context.Canceled {
				time.AfterFunc(time.Second, c.Close)
			}
			conn, err := c.NewL3Conn()
			c.Close()
			if conn != nil || !errors.Is(err, want) {
				t.Fatalf("startup: %v, want %v", err, want)
			}
		}
	})
}

func TestTunnelSummaryCountsRecoveries(t *testing.T) {
	c := NewClient(Options{TunnelState: func(string) {}})
	defer c.Close()
	for _, state := range []string{"connected", "reconnecting", "reconnecting", "connected", "connected"} {
		c.tunnelState(state)
	}
	if state, n, _ := c.TunnelSummary(); state != "connected" || n != 1 {
		t.Fatalf("state=%s reconnects=%d", state, n)
	}
}
