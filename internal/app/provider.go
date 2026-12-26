package app

import (
	"context"
	"fmt"
	"io"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/internal/config"
	"go4.org/netipx"
)

// ConnectDeps holds shared runtime dependencies for establishing a VPN session.
type ConnectDeps struct {
	OnFailure       func(error)
	Challenge       authchallenge.Handler
	UnderlayDialer  client.UnderlayDialer
	TLSKeyLogWriter io.Writer
}

// Provider encapsulates protocol-specific connection, resource policy, and logout logic.
type Provider interface {
	Connect(ctx context.Context, cfg *config.Config, deps ConnectDeps) (client.Client, *SessionHandle, error)
	EnrichResources(cfg config.Config, ipResources []client.IPResource, ipSet *netipx.IPSet, domainResources client.DomainResources) ([]client.IPResource, *netipx.IPSet, client.DomainResources)
	DefaultTUNRoutes(cfg config.Config) []string
	Logout(cfg config.Config, path string, expected []byte) error
}

// GetProvider returns the Provider for the given protocol name.
func GetProvider(protocol string) (Provider, error) {
	switch protocol {
	case "easyconnect":
		return easyConnectProvider{}, nil
	case "atrust":
		return aTrustProvider{}, nil
	default:
		return nil, fmt.Errorf("unsupported protocol %q", protocol)
	}
}
