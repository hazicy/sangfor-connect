package atrust

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/hazicy/sangfor-connect/internal/tcpip"
)

const (
	l3Version        = 0x05
	cmdAuthReq       = 0x13
	cmdAuthResp      = 0x93
	cmdDataReq       = 0x14
	cmdDataResp      = 0x94
	cmdHeartbeatReq  = 0x15
	cmdHeartbeatResp = 0x95
	cmdSecondVipResp = 0x96

	heartbeatRead  uint32 = 1
	heartbeatWrite uint32 = 2

	tunnelIOTimeout           = 30 * time.Second
	defaultHeartbeatInterval  = 5 * time.Second
	defaultHeartbeatMissLimit = 3
	defaultAuthTimeout        = 5 * time.Second
	defaultAuthScanInterval   = 250 * time.Millisecond
	defaultAuthRetryWait      = 10 * time.Second
	defaultAuthMaxAttempts    = 3
	defaultAuthBatchSize      = 64
	authImmediateRetryStatus  = 0x84
	authRetryStatusMin        = 0x85
	authRetryStatusMax        = 0x87
)

var errL3TunnelAuthTimeout = errors.New("l3-tunnel auth timeout")

type clientInfo struct {
	onInvalid    func(error)
	sid          string
	sidProvider  func() (string, error)
	deviceID     string
	connectionID string
	username     string
}

func (info clientInfo) currentSID() (string, error) {
	if info.sidProvider != nil {
		return info.sidProvider()
	}
	return info.sid, nil
}

type l3TunnelConn struct {
	metrics            tunnelMetrics
	closeReason        string // published by closing closeCh
	addr               string
	tlsConn            *tls.Conn
	reader             *bufio.Reader
	writeMu            sync.Mutex
	incoming           chan []byte
	closeOnce          sync.Once
	closeCh            chan struct{}
	conntrackMgr       *conntrackMgr
	signKey            []byte
	info               clientInfo
	onVIP              func([]net.IP)
	initialVIP         []net.IP
	heartbeatInterval  time.Duration
	heartbeatMissLimit int32
	heartbeatMisses    int32
	heartbeatActivity  atomic.Uint32
	probeNow           chan struct{}
	authWake           chan struct{}
	writeFrameHook     func([]byte) error
	dataStream         []byte
}

func newL3TunnelConn(ctx context.Context, dialTLS func(context.Context, string, string, *tls.Config) (*tls.Conn, error), addr string, info clientInfo, signKeyHex string, conntrackMgr *conntrackMgr, onVIP func([]net.IP)) (*l3TunnelConn, error) {
	tlsConn, err := dialTLS(ctx, "tcp", addr, tunnelTLSConfig(nil))
	if err != nil {
		return nil, err
	}

	signKey, err := hex.DecodeString(signKeyHex)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("invalid sign key: %w", err)
	}

	c := &l3TunnelConn{
		addr:               addr,
		tlsConn:            tlsConn,
		reader:             bufio.NewReader(tlsConn),
		incoming:           make(chan []byte, 128),
		closeCh:            make(chan struct{}),
		conntrackMgr:       conntrackMgr,
		signKey:            signKey,
		info:               info,
		onVIP:              onVIP,
		heartbeatInterval:  defaultHeartbeatInterval,
		probeNow:           make(chan struct{}, 1),
		heartbeatMissLimit: defaultHeartbeatMissLimit,
		authWake:           make(chan struct{}, 1),
	}
	if err := c.withContextDeadline(ctx, c.authTunnel); err != nil {
		_ = c.Close()
		return nil, err
	}

	return c, nil
}

// Start only after the selected node has been revalidated.
func (c *l3TunnelConn) start() {
	if len(c.initialVIP) > 0 && c.onVIP != nil {
		c.onVIP(c.initialVIP)
	}
	if c.reader != nil {
		go c.authLoop()
		go c.readLoop()
		go c.heartbeatLoop()
	}
}

func (c *l3TunnelConn) withContextDeadline(ctx context.Context, operation func() error) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		return operation()
	}
	if err := c.tlsConn.SetDeadline(deadline); err != nil {
		return err
	}
	operationErr := operation()
	clearErr := c.tlsConn.SetDeadline(time.Time{})
	if operationErr != nil {
		return operationErr
	}
	return clearErr
}

func (c *l3TunnelConn) Close() error { return c.closeWithReason("connection closed") }

func (c *l3TunnelConn) closeWithReason(reason string) error {
	var err error
	c.closeOnce.Do(func() {
		c.closeReason = reason
		close(c.closeCh)
		err = c.tlsConn.Close()
	})
	return err
}

func (c *l3TunnelConn) readLoop() {
	for {
		// Bound the entire frame, including a stalled partial header or payload.
		if err := c.tlsConn.SetReadDeadline(time.Now().Add(tunnelIOTimeout)); err != nil {
			_ = c.closeWithReason("read deadline: " + err.Error())
			return
		}
		fr, err := c.readFrame()
		if err != nil {
			log.DebugPrintf("l3-tunnel read frame failed: %v", err)
			_ = c.closeWithReason("read: " + err.Error())
			return
		}

		c.metrics.received(fr.cmd == cmdHeartbeatResp)
		switch fr.cmd {
		case cmdDataResp:
			c.dataStream = append(c.dataStream, fr.payload...)
			packets, remaining, err := splitIncomingIPPackets(c.dataStream)
			if err != nil {
				log.DebugPrintf("l3-tunnel parse data stream failed: %v", err)
				_ = c.closeWithReason("invalid data stream")
				return
			}
			c.dataStream = remaining
			if len(packets) > 0 {
				c.heartbeatActivity.Or(heartbeatRead)
			}
			if log.DebugEnabled() {
				log.DebugPrintf("l3-tunnel recv data packets=%d payloadLen=%d buffered=%d", len(packets), len(fr.payload), len(remaining))
			}
			for _, pkt := range packets {
				c.refreshIncomingConntrack(pkt)
				if !c.deliverIncoming(pkt) {
					return
				}
			}
		case cmdAuthResp:
			log.DebugPrintf("l3-tunnel recv auth resp status=%d payloadLen=%d", fr.status, len(fr.payload))
			c.handleAuthResp(fr.status, fr.payload)
		case cmdSecondVipResp:
			log.DebugPrintf("l3-tunnel recv vip update cmd=0x%02x status=%d payloadLen=%d", fr.cmd, fr.status, len(fr.payload))
			c.handleSecondVipResp(fr.status, fr.payload)
		case cmdHeartbeatResp:
			log.DebugPrintf("l3-tunnel recv heartbeat")
			c.heartbeatActivity.Store(0)
			atomic.StoreInt32(&c.heartbeatMisses, 0)
		default:
			log.DebugPrintf("l3-tunnel ignore cmd 0x%02x", fr.cmd)
		}
	}
}

func (c *l3TunnelConn) refreshIncomingConntrack(packet []byte) {
	ipPacket := tcpip.IPv4Packet(packet)
	if !ipPacket.Valid() {
		return
	}
	meta, err := buildPacketMeta(ipPacket)
	if err != nil {
		return
	}
	meta.srcIP, meta.dstIP = meta.dstIP, meta.srcIP
	meta.srcPort, meta.dstPort = meta.dstPort, meta.srcPort
	c.conntrackMgr.observePacket(connTrackKey(meta), packet, true)
}

func (c *l3TunnelConn) deliverIncoming(packet []byte) bool {
	select {
	case <-c.closeCh:
		return false
	default:
	}
	select {
	case c.incoming <- packet:
		return true
	case <-c.closeCh:
		return false
	default:
		log.DebugPrintf("l3-tunnel incoming packet queue full; dropping packet len=%d", len(packet))
		return true
	}
}

func (c *l3TunnelConn) heartbeatLoop() {
	interval := c.heartbeatInterval
	if interval <= 0 {
		interval = defaultHeartbeatInterval
	}
	missLimit := c.heartbeatMissLimit
	if missLimit <= 0 {
		missLimit = defaultHeartbeatMissLimit
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	// Wall time includes laptop sleep even when the monotonic clock pauses.
	last := time.Now().Unix()
	for {
		select {
		case <-c.closeCh:
			return
		case <-c.probeNow:
			// Do not charge an extra miss for a probe that is already in flight.
			if atomic.LoadInt32(&c.heartbeatMisses) > 0 {
				continue
			}
			ticker.Reset(interval)
			c.heartbeatActivity.Store(0)
		case <-ticker.C:
			c.conntrackMgr.removeExpired()
			if time.Now().Unix()-last > 30 {
				c.heartbeatActivity.Store(0)
			}
		}
		last = time.Now().Unix()
		if !c.heartbeatTick(missLimit) {
			return
		}
	}
}

func (c *l3TunnelConn) heartbeatTick(missLimit int32) bool {
	// A successful local write alone cannot prove that the peer is reachable.
	// Consume both directions together so activity never spans two intervals.
	if c.heartbeatActivity.Swap(0) == heartbeatRead|heartbeatWrite {
		atomic.StoreInt32(&c.heartbeatMisses, 0)
		return true
	}
	misses := atomic.LoadInt32(&c.heartbeatMisses)
	if misses >= missLimit {
		log.DebugPrintf("l3-tunnel heartbeat timed out after %d missed responses", misses)
		_ = c.closeWithReason("heartbeat timeout")
		return false
	}
	// Replies have no sequence number. Skip ambiguous samples after a missed reply.
	if atomic.AddInt32(&c.heartbeatMisses, 1) == 1 {
		now := time.Now()
		c.metrics.probe.Store(&now)
	} else {
		c.metrics.probe.Store(nil)
	}

	if err := c.writeFrame([]byte{l3Version, cmdHeartbeatReq, 0x00, 0x00}); err != nil {
		log.DebugPrintf("l3-tunnel heartbeat write failed: %v", err)
		_ = c.closeWithReason("heartbeat write failed")
		return false
	}
	return true
}

func (c *l3TunnelConn) ReadPacket() ([]byte, error) {
	select {
	case pkt := <-c.incoming:
		return pkt, nil
	case <-c.closeCh:
		return nil, io.EOF
	}
}

func (c *l3TunnelConn) WritePacket(meta packetMeta, appID, nodeGroupID string, pkt []byte) error {
	ct := c.conntrackMgr.getOrCreate(meta.key, appID, nodeGroupID)
	c.conntrackMgr.observePacket(meta.key, pkt, false)
	ct.sendMu.Lock()
	defer ct.sendMu.Unlock()

	token, authErr, authenticated := c.conntrackMgr.authResult(ct)
	if authenticated {
		if authErr != nil {
			return authErr
		}
		return c.writeAuthenticatedPacket(ct, meta, appID, nodeGroupID, token, pkt)
	}

	_, err := c.conntrackMgr.cachePacket(ct, meta, pkt)
	if errors.Is(err, errPendingPacketCacheFull) {
		log.DebugPrintf("l3-tunnel pending packet cache full for %s; dropping packet", ct.key)
		return nil
	}
	if err != nil {
		return err
	}
	c.notifyAuth()
	return nil
}

func (c *l3TunnelConn) writeAuthenticatedPacket(ct *conntrack, meta packetMeta, appID, nodeGroupID, token string, pkt []byte) error {
	if len(token) > 0xFF {
		return fmt.Errorf("l3-tunnel connect token too long: %d", len(token))
	}
	frame := getDataPayload(token, pkt)
	defer putDataPayload(frame)
	payload := frame.payload
	if log.DebugEnabled() {
		log.DebugPrintf("l3-tunnel send data meta=%s appID=%s group=%s authID=%d tokenLen=%d pktLen=%d payloadLen=%d", formatMeta(meta), appID, nodeGroupID, ct.authID, len(token), len(pkt), len(payload))
	}
	err := c.writeFrame(payload)
	return err
}

func (c *l3TunnelConn) handleSecondVipResp(status byte, payload []byte) {
	if status != 0 {
		log.DebugPrintf("l3-tunnel second vip status %d", status)
		return
	}
	ips := extractVIPs(payload)
	if len(ips) == 0 {
		return
	}
	if c.onVIP != nil {
		c.onVIP(ips)
	}
}

func connTrackKey(meta packetMeta) string {
	return fmt.Sprintf("%d:%d:%s:%d-%s:%d", meta.atype, meta.proto, meta.srcIP.String(), meta.srcPort, meta.dstIP.String(), meta.dstPort)
}
