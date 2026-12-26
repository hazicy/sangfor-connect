package easyconnect

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/refraction-networking/utls"
)

var (
	// The macOS 7.6.7.4 svpnservice HandCmdMsg table handles SHUTDOWN
	// separately from the four RECONNECTLATER reasons.
	ErrSangforShutdown        = errors.New("sangfor: SHUTDOWN (cmd 0x08)")
	ErrSangforReconnectLater  = errors.New("sangfor: RECONNECT_LATER")
	errSangforSessionConflict = errors.New("sangfor: VPN IP or session conflict")
	errVPNHandshakeClosed     = errors.New("VPN handshake closed before reply")
)

type fakeHeartBeatExtension struct {
	*tls.GenericExtension
}

func (e *fakeHeartBeatExtension) Len() int {
	return 5
}

func (e *fakeHeartBeatExtension) Read(b []byte) (n int, err error) {
	if len(b) < e.Len() {
		return 0, io.ErrShortBuffer
	}
	b[1] = 0x0f
	b[3] = 1
	b[4] = 1

	return e.Len(), io.EOF
}

// Create a special TLS connection to the VPN server
func (c *Client) tlsConn(ctx context.Context, tunnelType string) (*tls.UConn, error) {
	// Dial the VPN server
	dialConn, err := c.dialContext(ctx, "tcp", c.server)
	if err != nil {
		return nil, fmt.Errorf("TCP dial: %w", err)
	}
	tuneTunnelSocket(dialConn)
	log.Println("Socket: connected to:", dialConn.RemoteAddr())

	// Use uTLS to construct a weird TLS Client Hello (required by Sangfor)
	// The VPN and HTTP Server share port 443, Sangfor uses a special SessionID to distinguish them
	conn := tls.UClient(dialConn, &tls.Config{
		InsecureSkipVerify: true,
		KeyLogWriter:       c.tlsKeyLogWriter,
	}, tls.HelloCustom)

	random := make([]byte, 32)
	_, _ = rand.Read(random) // Ignore err
	_ = conn.SetClientRandom(random)
	_ = conn.SetTLSVers(tls.VersionTLS11, tls.VersionTLS11, []tls.TLSExtension{})
	conn.HandshakeState.Hello.Vers = tls.VersionTLS11
	conn.HandshakeState.Hello.CipherSuites = []uint16{tls.TLS_RSA_WITH_RC4_128_SHA, tls.FAKE_TLS_EMPTY_RENEGOTIATION_INFO_SCSV}
	conn.HandshakeState.Hello.CompressionMethods = []uint8{0}
	conn.HandshakeState.Hello.SessionId = make([]byte, 32)
	copy(conn.HandshakeState.Hello.SessionId, tunnelType)
	conn.Extensions = []tls.TLSExtension{&fakeHeartBeatExtension{}}
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	defer clearDeadline()
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}

	log.Println("TLS: connected to:", conn.RemoteAddr())

	return conn, nil
}

// RecvConn create a special TLS connection to receive data from the VPN server
func (c *Client) RecvConn() (*tls.UConn, error) {
	return c.recvConn(c.lifecycleCtx)
}

func (c *Client) recvConn(parent context.Context) (*tls.UConn, error) {
	token, err := c.snapshotToken()
	if err != nil {
		return nil, err
	}
	ipReverse := c.snapshotIPReverse()

	ctx, cancel := c.rawRequestContextFrom(parent)
	defer cancel()
	conn, err := c.tlsConn(ctx, "L3IP")
	if err != nil {
		return nil, err
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = conn.Close()
		}
	}()
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer clearDeadline()

	// RECV STREAM START
	message := []byte{0x06, 0x00, 0x00, 0x00}
	message = append(message, token[:]...)
	message = append(message, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}...)
	message = append(message, ipReverse...)

	if err := exchangePacketStreamHandshake(conn, message, "receive", 0x01); err != nil {
		return nil, err
	}
	succeeded = true
	return conn, nil
}

// SendConn establishes the L3IP packet stream used to send traffic.
func (c *Client) SendConn() (*tls.UConn, error) {
	return c.sendConn(c.lifecycleCtx)
}

func (c *Client) sendConn(parent context.Context) (*tls.UConn, error) {
	token, err := c.snapshotToken()
	if err != nil {
		return nil, err
	}
	ipReverse := c.snapshotIPReverse()

	ctx, cancel := c.rawRequestContextFrom(parent)
	defer cancel()
	conn, err := c.tlsConn(ctx, "L3IP")
	if err != nil {
		return nil, err
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = conn.Close()
		}
	}()
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		return nil, err
	}
	defer clearDeadline()

	// SEND STREAM START
	message := []byte{0x05, 0x00, 0x00, 0x00}
	message = append(message, token[:]...)
	message = append(message, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}...)
	message = append(message, ipReverse...)

	if err := exchangePacketStreamHandshake(conn, message, "send", 0x02); err != nil {
		return nil, err
	}
	succeeded = true
	return conn, nil
}

// Success and error codes of the L3IP packet-stream handshake. The same code
// point values are used by the gateway's other tunnel flavours, so the
// semantics (IPVALID / SHUTDOWN / RECONNECTLATER_* / IPKICK) are shared.
func exchangePacketStreamHandshake(conn io.ReadWriter, message []byte, direction string, success byte) error {
	if n, err := conn.Write(message); err != nil {
		return fmt.Errorf("%s VPN handshake write: %w", direction, err)
	} else if n != len(message) {
		return fmt.Errorf("%s VPN handshake write: %w", direction, io.ErrShortWrite)
	}

	reply := make([]byte, 1500)
	n, err := conn.Read(reply)
	if n == 0 {
		switch {
		case err == nil, errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return fmt.Errorf("%s VPN handshake reply: %w", direction, errors.Join(errVPNHandshakeClosed, err))
		default:
			return fmt.Errorf("%s VPN handshake reply: %w", direction, err)
		}
	}
	switch reply[0] {
	case success:
		return nil
	case 0x05:
		return fmt.Errorf("%s VPN handshake reply: IP_IS_BUSY (0x05): %w: %w", direction, ErrSangforReconnectLater, errSangforSessionConflict)
	case 0x06:
		return fmt.Errorf("%s VPN handshake reply: MEMORY_POOL (0x06): %w", direction, ErrSangforReconnectLater)
	case 0x07:
		return fmt.Errorf("%s VPN handshake reply: SYSTEM_IS_BUSY (0x07): %w", direction, ErrSangforReconnectLater)
	case 0x08:
		return fmt.Errorf("%s VPN handshake reply: %w", direction, ErrSangforShutdown)
	case 0x09:
		return fmt.Errorf("%s VPN handshake reply: CONFLICT (0x09): %w: %w", direction, ErrSangforReconnectLater, errSangforSessionConflict)
	default:
		return fmt.Errorf("unexpected %s VPN handshake reply: 0x%02x", direction, reply[0])
	}
}
