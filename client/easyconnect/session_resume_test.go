package easyconnect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	tls "github.com/refraction-networking/utls"
)

func TestHTTPTransportBypassesEnvironmentProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	c := NewClient(Options{})
	t.Cleanup(c.Close)

	transport, ok := c.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", c.httpClient.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("gateway portal requests must bypass the system HTTP proxy")
	}
}

func TestAdoptTwfIDRebuildsPacketToken(t *testing.T) {
	const sessionID = "0123456789abcdef0123456789abcde" // 31 chars

	c := NewClient(Options{SessionID: "0123456789abcdef"})
	t.Cleanup(c.Close)
	if err := c.setToken(sessionID); err != nil {
		t.Fatal(err)
	}
	if got, want := string(c.token[:]), sessionID+"\x00"+"0123456789abcdef"; got != want {
		t.Fatalf("token = %q, want %q", got, want)
	}

	c.adoptTwfID("fedcba9876543210")
	if got := c.SessionID(); got != "fedcba9876543210" {
		t.Fatalf("session id = %q after rotation", got)
	}
	if got, want := string(c.token[:]), sessionID+"\x00"+"fedcba9876543210"; got != want {
		t.Fatalf("token = %q, want %q", got, want)
	}

	// The same id must not touch the token.
	before := string(c.token[:])
	c.adoptTwfID("fedcba9876543210")
	if got := string(c.token[:]); got != before {
		t.Fatal("token changed without a session rotation")
	}
	if !strings.HasSuffix(before, "fedcba9876543210") {
		t.Fatalf("token suffix = %q", before)
	}
}

func TestPacketStreamResetDropsConnection(t *testing.T) {
	raw, peer := net.Pipe()
	defer peer.Close()
	tlsConn := tls.UClient(raw, &tls.Config{}, tls.HelloGolang)

	stream := packetStream{conn: tlsConn, recovery: context.Background()}
	stream.reset(nil)

	if stream.conn != nil {
		t.Fatal("reset left the stream connected")
	}
	if _, err := raw.Write([]byte("x")); err == nil {
		t.Fatal("old connection is still writable after reset")
	}
}

func TestHandleNetworkChangeResetsActiveTunnels(t *testing.T) {
	c := NewClient(Options{SessionID: "0123456789abcdef"})
	t.Cleanup(c.Close)

	raw, peer := net.Pipe()
	defer peer.Close()
	tlsConn := tls.UClient(raw, &tls.Config{}, tls.HelloGolang)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	open := func() (*tls.UConn, error) { return nil, io.EOF }
	state := func(string) {}
	conn := &L3Conn{
		owner:  c,
		cancel: cancel,
		send:   packetStream{conn: tlsConn, recovery: ctx, open: open, state: state},
		recv:   packetStream{recovery: ctx, open: open, state: state},
	}
	c.registerL3Conn(conn)

	c.handleNetworkChange()

	if conn.send.conn != nil || conn.recv.conn != nil {
		t.Fatal("resume did not drop the existing packet streams")
	}
}

func TestDecodeRequestIPReply(t *testing.T) {
	ok := []byte{0x00, 0x00, 0x00, 0x00, 192, 168, 1, 7}
	ip, err := decodeRequestIPReply(ok)
	if err != nil || !ip.Equal(net.IPv4(192, 168, 1, 7)) {
		t.Fatalf("success reply: ip=%v err=%v", ip, err)
	}

	for _, tt := range []struct {
		name    string
		reply   []byte
		wantErr error
	}{
		{"ip is busy", []byte{0x05, 0, 0, 0}, ErrSangforReconnectLater},
		{"conflict", []byte{0x09, 0, 0, 0}, errSangforSessionConflict},
		{"memory pool", []byte{0x06, 0, 0, 0}, ErrSangforReconnectLater},
		{"system busy", []byte{0x07, 0, 0, 0}, ErrSangforReconnectLater},
		{"shutdown", []byte{0x08, 0, 0, 0}, ErrSangforShutdown},
		{"empty", nil, errVPNHandshakeClosed},
		{"unexpected", []byte{0x42, 0, 0, 0}, nil},
		{"short success", []byte{0x00, 0, 0, 0}, nil},
	} {
		if _, err := decodeRequestIPReply(tt.reply); err == nil {
			t.Fatalf("%s: expected an error", tt.name)
		} else if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
			t.Fatalf("%s: err = %v, want %v", tt.name, err, tt.wantErr)
		}
	}
}

func TestClassifySessionFailureEscalatesTunnels(t *testing.T) {
	c := NewClient(Options{SessionID: "0123456789abcdef"})
	t.Cleanup(c.Close)

	state := func() (*L3Conn, *string) {
		var got string
		conn := &L3Conn{
			send: packetStream{state: func(s string) { got = s }},
			recv: packetStream{state: func(s string) {}},
		}
		return conn, &got
	}

	conn, got := state()
	c.registerL3Conn(conn)
	if !c.classifySessionFailure(ErrSangforShutdown) {
		t.Fatal("SHUTDOWN must be classified as terminal")
	}
	if *got != "gateway-ended-session" {
		t.Fatalf("state = %q, want gateway-ended-session", *got)
	}

	conn, got = state()
	c.registerL3Conn(conn)
	if !c.classifySessionFailure(fmt.Errorf("probe: %w: %w", ErrSangforReconnectLater, errSangforSessionConflict)) {
		t.Fatal("session conflict must be classified as terminal")
	}
	if *got != "relogin-required" {
		t.Fatalf("state = %q, want relogin-required", *got)
	}

	conn, got = state()
	c.registerL3Conn(conn)
	if c.classifySessionFailure(ErrSangforReconnectLater) {
		t.Fatal("a busy gateway must not force a fresh login")
	}
	if *got != "" {
		t.Fatalf("state = %q after transient failure", *got)
	}
}
