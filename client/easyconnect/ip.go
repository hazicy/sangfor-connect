package easyconnect

import (
	"fmt"
	"net"
	"runtime"
	"time"

	"github.com/hazicy/sangfor-connect/internal/log"
)

func (c *Client) requestIP() error {
	c.requestIPMu.Lock()
	defer c.requestIPMu.Unlock()
	// Release the previous IP/session control stream first; the gateway rejects
	// a second one for the same virtual IP while the old one is still open.
	c.requestIPConnMu.Lock()
	if c.requestIPConn != nil {
		_ = c.requestIPConn.Close()
		c.requestIPConn = nil
	}
	c.requestIPConnMu.Unlock()

	ctx, cancel := c.rawRequestContext()
	defer cancel()
	conn, err := c.tlsConn(ctx, "L3IP")
	if err != nil {
		return err
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = conn.Close()
		}
	}()
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		return err
	}
	defer clearDeadline()

	token, err := c.snapshotToken()
	if err != nil {
		return err
	}

	// Request IP Packet
	message := []byte{0x00, 0x00, 0x00, 0x00}
	message = append(message, token[:]...)
	message = append(message, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff}...)

	n, err := conn.Write(message)
	if err != nil {
		return err
	}

	log.DebugPrintf("Request IP: wrote %d bytes", n)
	log.DebugDumpHex(message[:n])

	reply := make([]byte, 0x80)
	n, err = conn.Read(reply)
	if err != nil {
		return err
	}

	log.DebugPrintf("Request IP: read %d bytes", n)
	log.DebugDumpHex(reply[:n])

	ip, err := decodeRequestIPReply(reply[:n])
	if err != nil {
		return err
	}

	if err := c.applyIP(ip); err != nil {
		return err
	}
	if c.underlayDialer != nil {
		c.underlayDialer.ExcludeIP(ip)
	}

	log.Printf("Client IP: %s", ip.String())

	// Request IP conn CAN NOT be closed, otherwise tx/rx handshake will fail
	c.setRequestIPConn(conn)
	succeeded = true

	return nil
}

// Publish both representations only after the local stack accepts the IP.
// The handler may read the current session, so run it outside sessionMu.
func (c *Client) applyIP(ip net.IP) error {
	c.sessionMu.RLock()
	previous, handler := c.ip, c.ipUpdateHandler
	c.sessionMu.RUnlock()
	if handler != nil && previous != nil && !previous.Equal(ip) {
		if err := handler(ip); err != nil {
			return fmt.Errorf("update local stack IP from %s to %s: %w", previous, ip, err)
		}
	}
	c.sessionMu.Lock()
	c.ip = ip
	c.ipReverse = []byte{ip[3], ip[2], ip[1], ip[0]}
	c.sessionMu.Unlock()
	return nil
}

// decodeRequestIPReply classifies the gateway's answer to SEND_IP (0x00).
// The macOS svpnservice HandCmdMsg table defines these codes; mapping them here
// gives the recovery loop the same semantics as the official RECONNECT flow
// (IPVALID / SHUTDOWN / IPKICK / RECONNECTLATER_*).
func decodeRequestIPReply(reply []byte) (net.IP, error) {
	if len(reply) == 0 {
		return nil, fmt.Errorf("request IP reply is empty: %w", errVPNHandshakeClosed)
	}
	switch reply[0] {
	case 0x00: // SEND_IP accepted (official equivalent: IPVALID)
	case 0x05: // IP_IS_BUSY
		return nil, fmt.Errorf("request IP reply: IP_IS_BUSY (0x05): %w: %w", ErrSangforReconnectLater, errSangforSessionConflict)
	case 0x06: // MEMORY_POOL
		return nil, fmt.Errorf("request IP reply: MEMORY_POOL (0x06): %w", ErrSangforReconnectLater)
	case 0x07: // SYSTEM_IS_BUSY
		return nil, fmt.Errorf("request IP reply: SYSTEM_IS_BUSY (0x07): %w", ErrSangforReconnectLater)
	case 0x08: // SHUTDOWN
		return nil, fmt.Errorf("request IP reply: %w", ErrSangforShutdown)
	case 0x09: // CONFLICT
		return nil, fmt.Errorf("request IP reply: CONFLICT (0x09): %w: %w", ErrSangforReconnectLater, errSangforSessionConflict)
	default:
		return nil, fmt.Errorf("unexpected request IP reply: 0x%02x", reply[0])
	}
	if len(reply) < 8 {
		return nil, fmt.Errorf("request IP reply too short: %d bytes", len(reply))
	}
	return append(net.IP(nil), reply[4:8]...), nil
}

func (c *Client) setRequestIPConn(conn net.Conn) {
	c.requestIPConnMu.Lock()
	if c.requestIPConn != nil {
		_ = c.requestIPConn.Close()
	}
	c.requestIPConn = conn
	c.requestIPConnMu.Unlock()

	c.requestIPKeepAlive.Do(func() {
		go c.requestIPKeepAliveLoop()
	})
}

func (c *Client) requestIPKeepAliveLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.lifecycleCtx.Done():
			return
		case <-ticker.C:
			c.requestIPConnMu.Lock()
			conn := c.requestIPConn
			c.requestIPConnMu.Unlock()
			runtime.KeepAlive(conn)
		}
	}
}
