package easyconnect

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	tls "github.com/refraction-networking/utls"
)

func TestPacketStreamRecoversAfterEOFAndFailedReopen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	first, firstPeer := net.Pipe()
	defer firstPeer.Close()
	reopened, reopenedPeer := net.Pipe()
	defer reopenedPeer.Close()
	firstTLS := tls.UClient(first, &tls.Config{}, tls.HelloGolang)
	reopenedTLS := tls.UClient(reopened, &tls.Config{}, tls.HelloGolang)
	defer reopenedTLS.Close()

	var opens int
	var state string
	stream := packetStream{
		conn:     firstTLS,
		recovery: ctx,
		state:    func(next string) { state = next },
		open: func() (*tls.UConn, error) {
			opens++
			if opens == 1 {
				return nil, io.EOF
			}
			return reopenedTLS, nil
		},
	}
	n, err := stream.transferStream(make([]byte, 1), func(conn *tls.UConn, _ []byte) (int, error) {
		if conn == firstTLS {
			return 0, io.EOF
		}
		return 1, nil
	}, time.Millisecond)
	if err != nil || n != 1 || opens != 2 || state != "connected" {
		t.Fatalf("got n=%d, err=%v, opens=%d, state=%q", n, err, opens, state)
	}
}

func TestPacketStreamStopsDuringReconnect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opens := 0
	stream := packetStream{
		recovery: ctx,
		state: func(state string) {
			if state == "reconnecting" {
				cancel()
			}
		},
		open: func() (*tls.UConn, error) {
			opens++
			return nil, io.EOF
		},
	}
	_, err := stream.transfer(nil, func(*tls.UConn, []byte) (int, error) {
		t.Fatal("transfer called without an open connection")
		return 0, nil
	})
	if !errors.Is(err, net.ErrClosed) || opens != 1 {
		t.Fatalf("got err=%v, opens=%d", err, opens)
	}
}

func TestPacketStreamRequestsReloginAfterRepeatedReplacementEOF(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var opens int
	var state string
	stream := packetStream{
		recovery: ctx,
		state:    func(next string) { state = next },
		open: func() (*tls.UConn, error) {
			opens++
			return nil, errVPNHandshakeClosed
		},
	}
	_, err := stream.transferStream(nil, func(*tls.UConn, []byte) (int, error) {
		t.Fatal("transfer called without an open connection")
		return 0, nil
	}, time.Millisecond)
	if !errors.Is(err, net.ErrClosed) || opens != 5 || state != "relogin-required" {
		t.Fatalf("got err=%v, opens=%d, state=%q", err, opens, state)
	}
}

func TestPacketStreamKeepsTryingDuringGatewayCapacityDeferral(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opens := 0
	stream := packetStream{
		recovery: ctx,
		state: func(state string) {
			if state != "reconnecting" {
				t.Fatalf("unexpected state %q", state)
			}
		},
		open: func() (*tls.UConn, error) {
			opens++
			if opens == 6 {
				cancel()
			}
			return nil, ErrSangforReconnectLater
		},
	}
	_, err := stream.transferStream(nil, func(*tls.UConn, []byte) (int, error) {
		t.Fatal("transfer called without an open connection")
		return 0, nil
	}, time.Millisecond)
	if !errors.Is(err, net.ErrClosed) || opens != 6 {
		t.Fatalf("got err=%v, opens=%d", err, opens)
	}
}
