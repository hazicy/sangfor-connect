package service

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/hazicy/sangfor-connect/internal/dial"
	"github.com/hazicy/sangfor-connect/internal/hook"
	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/hazicy/sangfor-connect/internal/resolve"
	"github.com/things-go/go-socks5"
)

// NewSocks5Server registers shutdown for a bound listener and returns its serving loop.
func NewSocks5Server(listener net.Listener, dialer *dial.Dialer, resolver *resolve.Resolver, user, password string) func() {
	authMethod := socksAuthMethod(listener.Addr(), user, password)

	server := socks5.NewServer(
		socks5.WithAuthMethods([]socks5.Authenticator{authMethod}),
		socks5.WithResolver(resolver),
		socks5.WithDial(dialer.DialIPPort),
		socks5.WithLogger(socks5.NewLogger(log.NewLogger("[SOCKS5] "))),
	)

	log.Printf("SOCKS5 server listening on %s", listener.Addr())

	hook.RegisterTerminalFunc("CloseSocks5Listener", func(ctx context.Context) error {
		log.Println("Closing SOCKS5 listener...")
		if err := listener.Close(); err != nil {
			return fmt.Errorf("close SOCKS5 listener failed: %w", err)
		}
		return nil
	})

	return func() {
		if err := server.Serve(listener); err != nil {
			if errors.Is(err, net.ErrClosed) {
				log.Println("SOCKS5 server closed")
			} else {
				log.Errorf("SOCKS5 listen failed: %v", err)
			}
		}
	}
}

func socksAuthMethod(addr net.Addr, user, password string) socks5.Authenticator {
	if user == "" || password == "" {
		warnUnauthenticatedProxy("SOCKS5", addr)
		return socks5.NoAuthAuthenticator{}
	}
	log.Println("SOCKS5 credentials and traffic are unencrypted. Use only on trusted networks.")
	return socks5.UserPassAuthenticator{Credentials: socks5.StaticCredentials{user: password}}
}
