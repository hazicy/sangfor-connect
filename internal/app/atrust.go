package app

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/hazicy/sangfor-connect/client"
	atrustclient "github.com/hazicy/sangfor-connect/client/atrust"
	"github.com/hazicy/sangfor-connect/client/atrust/auth"
	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/log"
	"go4.org/netipx"
)

type aTrustProvider struct{}

func (aTrustProvider) EnrichResources(_ config.Config, ipResources []client.IPResource, ipSet *netipx.IPSet, domainResources client.DomainResources) ([]client.IPResource, *netipx.IPSet, client.DomainResources) {
	return ipResources, ipSet, domainResources
}

func (aTrustProvider) DefaultTUNRoutes(_ config.Config) []string { return nil }

func (aTrustProvider) Connect(ctx context.Context, cfg *config.Config, deps ConnectDeps) (client.Client, *SessionHandle, error) {
	var resourceData []byte
	if cfg.ResourceFile != "" {
		var err error
		resourceData, err = os.ReadFile(cfg.ResourceFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read resource file: %w", err)
		}
	}

	dir, err := SessionDirectory("atrust")
	if err != nil {
		return nil, nil, fmt.Errorf("locate aTrust session directory: %w", err)
	}
	handle, err := OpenSession(dir, *cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("prepare aTrust session cache: %w", err)
	}
	log.Printf("aTrust session file: %s", handle.Path())

	var loginMethod auth.LoginMethod
	if cfg.SID == "" || cfg.DeviceID == "" || resourceData == nil {
		loginMethod, err = auth.NewLoginMethod(auth.LoginMethodOptions{
			AuthType:      cfg.AuthType,
			Username:      cfg.Username,
			Password:      cfg.Password,
			Phone:         cfg.Phone,
			Domain:        cfg.LoginDomain,
			GraphCodeFile: cfg.GraphCodeFile,
			CASTicket:     cfg.CasTicket,
			OAuth2Code:    cfg.OAuth2Code,
		})
		if err != nil {
			return nil, handle, fmt.Errorf("configure aTrust login: %w", err)
		}
	}

	atClient := atrustclient.NewClient(atrustclient.ClientOptions{
		OnFailure: deps.OnFailure,
		Session: atrustclient.SessionOptions{
			Username:     cfg.Username,
			SID:          cfg.SID,
			DeviceID:     cfg.DeviceID,
			MACAddresses: cfg.MACAddresses,
			SignKey:      cfg.SignKey,
		},
		UnderlayDialer:  deps.UnderlayDialer,
		TLSKeyLogWriter: deps.TLSKeyLogWriter,
	})

	log.Printf("VPN protocol: %s", cfg.Protocol)
	_, err = atClient.SetupContext(ctx, atrustclient.SetupOptions{
		ChallengeHandler:         deps.Challenge,
		ServerAddress:            cfg.ServerAddress,
		ServerPort:               cfg.ServerPort,
		LoginMethod:              loginMethod,
		TOTPSecret:               cfg.TOTPSecret,
		ClientData:               handle.Current(),
		ResourceData:             resourceData,
		BestNodesRefreshInterval: time.Duration(cfg.UpdateBestNodesInterval) * time.Second,
		SessionRefreshInterval:   time.Duration(cfg.SessionRefreshInterval) * time.Second,
		SaveClientData:           handle.Save,
	})
	if err != nil {
		atClient.Close()
		return nil, handle, err
	}
	return atClient, handle, nil
}

func (aTrustProvider) Logout(cfg config.Config, path string, expected []byte) error {
	return LogoutMatchingATrustSession(path, expected, func(data auth.ClientAuthData, save func([]auth.Cookie) error) error {
		host, port, err := SessionGateway(cfg, data)
		if err != nil {
			return err
		}
		return atrustclient.Logout(host, port, data, cfg.BindInterface, cfg.AutoDetectInterface, cfg.LocalDNSServer, save)
	})
}
