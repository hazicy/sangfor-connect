package client_test

import (
	"context"
	"net"
	"testing"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/client/atrust"
	"github.com/hazicy/sangfor-connect/client/easyconnect"
	"github.com/hazicy/sangfor-connect/internal/underlay"
)

type externalUnderlay struct{}

func (externalUnderlay) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, nil
}

func (externalUnderlay) ExcludeIP(net.IP) {}

var (
	_ client.UnderlayDialer = externalUnderlay{}
	_ client.UnderlayDialer = (*underlay.Dialer)(nil)
)

func TestPublicClientsAcceptExternalUnderlay(t *testing.T) {
	var dialer client.UnderlayDialer = externalUnderlay{}

	easyClient := easyconnect.NewClient(easyconnect.Options{
		Server:         "vpn.example.com:443",
		UnderlayDialer: dialer,
	})
	if easyClient == nil {
		t.Fatal("easyconnect.NewClient returned nil")
	}
	easyClient.Close()

	aTrustClient := atrust.NewClient(atrust.ClientOptions{UnderlayDialer: dialer})
	if aTrustClient == nil {
		t.Fatal("atrust.NewClient returned nil")
	}
	aTrustClient.Close()
}
