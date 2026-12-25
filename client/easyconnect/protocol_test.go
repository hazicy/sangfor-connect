package easyconnect

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestPacketStreamHandshakeWithLocalGateway(t *testing.T) {
	tests := []struct {
		name     string
		reply    []byte
		want     error
		conflict bool
	}{
		{name: "accepted", reply: []byte{0x02}},
		{name: "IP busy", reply: []byte{0x05}, want: ErrSangforReconnectLater, conflict: true},
		{name: "memory pool", reply: []byte{0x06}, want: ErrSangforReconnectLater},
		{name: "system busy", reply: []byte{0x07}, want: ErrSangforReconnectLater},
		{name: "shutdown", reply: []byte{0x08}, want: ErrSangforShutdown},
		{name: "conflict", reply: []byte{0x09}, want: ErrSangforReconnectLater, conflict: true},
		{name: "EOF after handshake request", want: errVPNHandshakeClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, gateway := net.Pipe()
			defer client.Close()
			deadline := time.Now().Add(time.Second)
			_ = client.SetDeadline(deadline)
			_ = gateway.SetDeadline(deadline)

			request := make([]byte, 64)
			request[0] = 0x05
			gatewayDone := make(chan error, 1)
			go func() {
				defer gateway.Close()
				received := make([]byte, len(request))
				_, err := io.ReadFull(gateway, received)
				if err == nil && len(tt.reply) > 0 {
					_, err = gateway.Write(tt.reply)
				}
				gatewayDone <- err
			}()
			err := exchangePacketStreamHandshake(client, request, "send", 0x02)
			if gatewayErr := <-gatewayDone; gatewayErr != nil {
				t.Fatalf("fake gateway: %v", gatewayErr)
			}
			if !errors.Is(err, tt.want) || errors.Is(err, errSangforSessionConflict) != tt.conflict {
				t.Fatalf("got %v; want %v, conflict=%v", err, tt.want, tt.conflict)
			}
		})
	}
}
