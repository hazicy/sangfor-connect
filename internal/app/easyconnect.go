package app

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/hazicy/sangfor-connect/client"
	easyconnectclient "github.com/hazicy/sangfor-connect/client/easyconnect"
	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/hazicy/sangfor-connect/internal/underlay"
	"go4.org/netipx"
	"golang.org/x/crypto/pkcs12"
)

type easyConnectProvider struct{}

func (easyConnectProvider) EnrichResources(cfg config.Config, ipResources []client.IPResource, ipSet *netipx.IPSet, domainResources client.DomainResources) ([]client.IPResource, *netipx.IPSet, client.DomainResources) {
	if !cfg.DisableZJUConfig {
		if domainResources == nil {
			domainResources = make(client.DomainResources)
		}
		domainResources["zju.edu.cn"] = []client.DomainResource{{
			PortMin:  1,
			PortMax:  65535,
			Protocol: "all",
		}}
		if ipResources == nil {
			ipResources = []client.IPResource{}
		}
		ipResources = append([]client.IPResource{{
			IPMin:    net.ParseIP("10.0.0.0"),
			IPMax:    net.ParseIP("10.255.255.255"),
			PortMin:  1,
			PortMax:  65535,
			Protocol: "all",
		}}, ipResources...)

		ipSetBuilder := netipx.IPSetBuilder{}
		if ipSet != nil {
			ipSetBuilder.AddSet(ipSet)
		}
		ipSetBuilder.AddPrefix(netip.MustParsePrefix("10.0.0.0/8"))
		ipSet, _ = ipSetBuilder.IPSet()
	}

	for _, customProxyDomain := range cfg.CustomProxyDomain {
		if domainResources == nil {
			domainResources = make(client.DomainResources)
		}
		domainResources[customProxyDomain] = append(domainResources[customProxyDomain], client.DomainResource{
			PortMin:  1,
			PortMax:  65535,
			Protocol: "all",
		})
	}
	return ipResources, ipSet, domainResources
}

func (easyConnectProvider) DefaultTUNRoutes(cfg config.Config) []string {
	if !cfg.DisableZJUConfig {
		return []string{"10.0.0.0/8"}
	}
	return nil
}

func (easyConnectProvider) Connect(ctx context.Context, cfg *config.Config, deps ConnectDeps) (client.Client, *SessionHandle, error) {
	tlsCert := tls.Certificate{}
	if cfg.CertFile != "" {
		p12Data, err := os.ReadFile(cfg.CertFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read certificate file: %w", err)
		}
		key, cert, err := pkcs12.Decode(p12Data, cfg.CertPassword)
		if err != nil {
			return nil, nil, fmt.Errorf("decode certificate file: %w", err)
		}
		tlsCert = tls.Certificate{
			Certificate: [][]byte{cert.Raw},
			PrivateKey:  key.(crypto.PrivateKey),
			Leaf:        cert,
		}
	}

	dir, err := SessionDirectory("easyconnect")
	if err != nil {
		return nil, nil, fmt.Errorf("locate EasyConnect session directory: %w", err)
	}
	handle, err := OpenSession(dir, *cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("prepare EasyConnect session cache: %w", err)
	}
	log.Printf("EasyConnect session file: %s", handle.Path())

	ecClient := easyconnectclient.NewClient(easyconnectclient.Options{
		Context: ctx,
		TunnelState: func(state string) {
			log.Printf("EasyConnect tunnel: %s", state)
			if deps.OnFailure != nil && (state == "relogin-required" || state == "gateway-ended-session") {
				deps.OnFailure(fmt.Errorf("EasyConnect: %s", state))
			}
		},
		ChallengeHandler: deps.Challenge,
		Server:           net.JoinHostPort(cfg.ServerAddress, strconv.Itoa(cfg.ServerPort)),
		Auth: easyconnectclient.AuthOptions{
			Username:      cfg.Username,
			Password:      cfg.Password,
			TOTPSecret:    cfg.TOTPSecret,
			Certificate:   tlsCert,
			GraphCodeFile: cfg.GraphCodeFile,
		},
		SessionID:     cfg.TwfID,
		TestMultiLine: !cfg.DisableMultiLine,
		Resources: easyconnectclient.ResourceOptions{
			Fetch:          !cfg.DisableServerConfig,
			IncludeDomains: !cfg.SkipDomainResource,
		},
		UnderlayDialer:  deps.UnderlayDialer,
		TLSKeyLogWriter: deps.TLSKeyLogWriter,
	})

	log.Printf("VPN protocol: %s", cfg.Protocol)
	if err := ecClient.Setup(); err != nil {
		ecClient.Close()
		return nil, handle, err
	}
	if sid := ecClient.SessionID(); sid != "" {
		if err := handle.SaveEasyConnect(*cfg, sid); err != nil {
			log.Printf("Warning: failed to save EasyConnect session: %v", err)
		}
	}
	if ecClient.CanUseTCPTunnel() {
		cfg.TCPTunnelMode = true
	}
	return ecClient, handle, nil
}

func (easyConnectProvider) Logout(_ config.Config, path string, expected []byte) error {
	return LogoutEasyConnectFile(path, expected, func(data EasyConnectSessionData) error {
		dialer, err := underlay.New(underlay.Options{
			InterfaceName:  data.BindInterface,
			AutoDetect:     data.AutoDetect,
			LocalDNSServer: data.LocalDNSServer,
		})
		if err != nil {
			return err
		}
		defer dialer.Close()
		c := easyconnectclient.NewClient(easyconnectclient.Options{
			Server:         data.Server,
			SessionID:      data.SessionID,
			UnderlayDialer: dialer,
		})
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if err := c.Logout(ctx); err != nil {
			// HTTP errors can contain the request URL, including the credential.
			return errors.New("gateway logout failed; session credentials retained for retry")
		}
		return nil
	})
}
