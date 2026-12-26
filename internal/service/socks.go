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
	var authMethods []socks5.Authenticator
	if user != "" && password != "" {
		authMethods = append(authMethods, socks5.UserPassAuthenticator{
			Credentials: socks5.StaticCredentials{user: password},
		})

		log.Println("Neither traffic nor credentials are encrypted in the SOCKS5 protocol!")
		log.Println("DO NOT deploy it to the public network. All consequences and responsibilities have nothing to do with the developer")
	} else {
		authMethods = append(authMethods, socks5.NoAuthAuthenticator{})
	}

	server := socks5.NewServer(
		socks5.WithAuthMethods(authMethods),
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
