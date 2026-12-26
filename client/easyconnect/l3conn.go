package easyconnect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hazicy/sangfor-connect/log"
	tls "github.com/refraction-networking/utls"
)

// ErrTunnelUnavailable means an outbound packet could not be sent.
var ErrTunnelUnavailable = errors.New("VPN tunnel temporarily unavailable")

// L3Conn provides the VPN's two independent packet streams.
type L3Conn struct {
	send      packetStream
	recv      packetStream
	cancel    context.CancelFunc
	sendReady <-chan struct{}
	owner     *Client
}

type packetStream struct {
	operation sync.Mutex
	mu        sync.Mutex
	conn      *tls.UConn
	open      func() (*tls.UConn, error)
	closed    bool
	recovery  context.Context
	state     func(string)
}

func (s *packetStream) transfer(packet []byte, transfer func(*tls.UConn, []byte) (int, error)) (int, error) {
	s.operation.Lock()
	defer s.operation.Unlock()
	return s.transferStream(packet, transfer, time.Second)
}

func (s *packetStream) transferStream(packet []byte, transfer func(*tls.UConn, []byte) (int, error), backoff time.Duration) (int, error) {
	consecutiveRejections := 0
	var reopenedAt time.Time
	for attempt := 0; ; attempt++ {
		s.mu.Lock()
		conn := s.conn
		closed := s.closed
		s.mu.Unlock()
		if closed || (s.recovery != nil && s.recovery.Err() != nil) {
			return 0, net.ErrClosed
		}
		if conn == nil {
			next, err := s.open()
			if err != nil {
				if s.recovery == nil {
					return 0, err
				}
				if errors.Is(err, ErrSangforShutdown) {
					s.state("gateway-ended-session")
					log.Printf("VPN tunnel: %v; stop the proxy and log in again", err)
					return 0, net.ErrClosed
				}
				sessionFailure := errors.Is(err, errVPNHandshakeClosed) || errors.Is(err, errSangforSessionConflict)
				if !s.retry(err, &backoff, &consecutiveRejections, sessionFailure) {
					return 0, net.ErrClosed
				}
				continue
			}
			s.mu.Lock()
			if s.closed || (s.recovery != nil && s.recovery.Err() != nil) {
				s.mu.Unlock()
				_ = next.Close()
				return 0, net.ErrClosed
			}
			reopenedAt = time.Now()
			s.conn = next
			conn = next
			if s.recovery != nil {
				s.state("connected")
			}
			s.mu.Unlock()
		}
		n, err := transfer(conn, packet)
		if err == nil || errors.Is(err, ErrSangforShutdown) {
			return n, err
		}
		_ = conn.Close()
		s.mu.Lock()
		s.conn = nil
		s.mu.Unlock()
		if s.recovery != nil {
			if n > 0 {
				// Deliver bytes returned together with EOF before reopening.
				s.state("reconnecting")
				return n, nil
			}
			// A replacement stream can accept the handshake and still close
			// before passing any data. Count rapid closures, not an aged
			// connection dropping after idle or a network change.
			earlyEOF := !reopenedAt.IsZero() && time.Since(reopenedAt) < time.Second &&
				(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF))
			if !s.retry(fmt.Errorf("receive tunnel data: %w", err), &backoff, &consecutiveRejections, earlyEOF) {
				return 0, net.ErrClosed
			}
			continue
		}
		if n != 0 || attempt == 4 {
			return n, err
		}
	}
}

func (s *packetStream) retry(err error, backoff *time.Duration, consecutiveRejections *int, sessionFailure bool) bool {
	if s.recovery.Err() != nil {
		return false
	}
	// The threshold is local policy. Ordinary network failures and gateway
	// capacity deferrals do not count toward a fresh login.
	if sessionFailure {
		*consecutiveRejections += 1
	} else {
		*consecutiveRejections = 0
	}
	if *consecutiveRejections == 5 {
		log.Printf("VPN tunnel: replacement stream repeatedly failed (%v); fresh login required", err)
		s.state("relogin-required")
		return false
	}
	s.state("reconnecting")
	reportHeartbeatRejection(err)
	log.Printf("VPN tunnel: %v; retrying in %s", err, *backoff)
	timer := time.NewTimer(*backoff)
	defer timer.Stop()
	*backoff = min(*backoff+*backoff, 30*time.Second)
	select {
	case <-s.recovery.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *packetStream) close() {
	s.mu.Lock()
	s.closed = true
	conn := s.conn
	s.conn = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (c *L3Conn) Read(p []byte) (int, error) {
	if c.sendReady != nil {
		select {
		case <-c.sendReady:
		case <-c.recv.recovery.Done():
			return 0, net.ErrClosed
		}
	}
	return c.recv.transfer(p, (*tls.UConn).Read)
}

func (c *L3Conn) Write(p []byte) (int, error) {
	s := &c.send
	if s.recovery == nil {
		return s.transfer(p, (*tls.UConn).Write)
	}
	s.operation.Lock()
	defer s.operation.Unlock()
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	if s.recovery.Err() != nil {
		return 0, net.ErrClosed
	}
	if conn == nil {
		return 0, ErrTunnelUnavailable
	}
	var n int
	err := conn.SetWriteDeadline(time.Now().Add(easyConnectDialTimeout))
	if err == nil {
		n, err = conn.Write(p)
	}
	if err == nil {
		return n, nil
	}
	_ = conn.Close()
	s.mu.Lock()
	s.conn = nil
	s.mu.Unlock()
	s.state("reconnecting")
	// Retry the stream, not the packet. TCP can retransmit and UDP is lossy.
	go s.openSendStream(fmt.Errorf("send tunnel data: %w", err))
	return n, ErrTunnelUnavailable
}

// Only the initial opener or the writer which invalidated the current stream
// runs this loop. Outbound packets do not wait for a new TLS connection.
func (s *packetStream) openSendStream(cause error) {
	backoff := time.Second
	var rejections int
	if cause != nil && !s.retry(cause, &backoff, &rejections, false) {
		return
	}
	_, _ = s.transferStream(nil, func(*tls.UConn, []byte) (int, error) { return 0, nil }, backoff)
}

func (c *L3Conn) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	c.send.close()
	c.recv.close()
	if c.owner != nil {
		c.owner.unregisterL3Conn(c)
	}
	return nil
}

// resetStreams drops both packet streams so the recovery loops open fresh
// connections. Used after system sleep, where the kernel silently breaks the
// old sockets and reads can block until their TCP timeouts expire.
func (c *L3Conn) resetStreams() {
	c.send.reset()
	c.recv.reset()
	if c.owner != nil {
		go c.send.openSendStream(nil)
	}
}

// markState reports state for both streams. The aggregating state callback in
// newRecoveringL3Conn turns an escalation into cancellation of the tunnel.
func (c *L3Conn) markState(state string) {
	if c.send.state != nil {
		c.send.state(state)
	}
	if c.recv.state != nil {
		c.recv.state(state)
	}
}

func (s *packetStream) reset() {
	if s.recovery == nil {
		return
	}
	s.mu.Lock()
	conn := s.conn
	s.conn = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (c *Client) NewL3Conn() (io.ReadWriteCloser, error) {
	if c.tunnelState != nil {
		c.status.Store("starting")
		return c.newRecoveringL3Conn(), nil
	}
	send, err := c.SendConn()
	if err != nil {
		return nil, err
	}
	recv, err := c.RecvConn()
	if err != nil {
		_ = send.Close()
		return nil, err
	}
	return &L3Conn{
		send: packetStream{conn: send, open: c.SendConn},
		recv: packetStream{conn: recv, open: c.RecvConn},
	}, nil
}

// newRecoveringL3Conn keeps the two independent TLS streams recoverable without
// replacing the local proxy or authenticating again.
func (c *Client) newRecoveringL3Conn() *L3Conn {
	ctx, cancel := context.WithCancel(c.lifecycleCtx)
	var mu sync.Mutex
	states := [2]string{"starting", "starting"}
	last := "starting"
	sendReady := make(chan struct{})
	var sendReadyOnce sync.Once
	update := func(stream int) func(string) {
		return func(state string) {
			mu.Lock()
			defer mu.Unlock()
			if ctx.Err() != nil {
				return
			}
			states[stream] = state
			if stream == 0 && state == "connected" {
				sendReadyOnce.Do(func() { close(sendReady) })
			}
			next := "starting"
			switch {
			case states[0] == "gateway-ended-session" || states[1] == "gateway-ended-session":
				next = "gateway-ended-session"
			case states[0] == "relogin-required" || states[1] == "relogin-required":
				next = "relogin-required"
			case states[0] == "reconnecting" || states[1] == "reconnecting":
				next = "reconnecting"
			case states[0] == "connected" && states[1] == "connected":
				next = "connected"
			}
			if next != last {
				c.tunnelState(next)
				last = next
				switch next {
				case "gateway-ended-session", "relogin-required":
					cancel()
				case "reconnecting":
					// The official client has no power notifications: a socket
					// error (or TCP keepalive timeout) is what makes it rebuild
					// the session, including the IP-control stream.
					go c.handleNetworkChange()
				}
			}
		}
	}
	conn := &L3Conn{
		send:      packetStream{open: func() (*tls.UConn, error) { return c.sendConn(ctx) }, recovery: ctx, state: update(0)},
		recv:      packetStream{open: func() (*tls.UConn, error) { return c.recvConn(ctx) }, recovery: ctx, state: update(1)},
		cancel:    cancel,
		sendReady: sendReady,
		owner:     c,
	}
	c.registerL3Conn(conn)
	context.AfterFunc(ctx, func() { _ = conn.Close() })
	go conn.send.openSendStream(nil)
	return conn
}
