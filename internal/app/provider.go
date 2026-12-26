package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hazicy/sangfor-connect/client"
	atrustclient "github.com/hazicy/sangfor-connect/client/atrust"
	"github.com/hazicy/sangfor-connect/client/atrust/auth"
	"github.com/hazicy/sangfor-connect/client/authchallenge"
	easyconnectclient "github.com/hazicy/sangfor-connect/client/easyconnect"
	"github.com/hazicy/sangfor-connect/configs"
	"github.com/hazicy/sangfor-connect/internal/session"
	"github.com/hazicy/sangfor-connect/log"
	"github.com/hazicy/sangfor-connect/underlay"
	"go4.org/netipx"
	"golang.org/x/crypto/pkcs12"
	"net/netip"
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
	Name() string
	Connect(ctx context.Context, cfg *configs.Config, deps ConnectDeps) (client.Client, *SessionHandle, error)
	EnrichResources(cfg configs.Config, ipResources []client.IPResource, ipSet *netipx.IPSet, domainResources client.DomainResources) ([]client.IPResource, *netipx.IPSet, client.DomainResources)
	DefaultTUNRoutes(cfg configs.Config) []string
	Logout(cfg configs.Config, path string, expected []byte) error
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

// SessionHandle wraps a persisted session store for a specific protocol.
type SessionHandle struct {
	*session.Store
	Protocol string
}

// EasyConnectSessionData is persisted on disk for EasyConnect gateway logout.
// A session ID is a credential. Never include it in logs or error messages.
type EasyConnectSessionData struct {
	Server         string `json:"server"`
	SessionID      string `json:"session_id"`
	BindInterface  string `json:"bind_interface,omitempty"`
	AutoDetect     bool   `json:"auto_detect,omitempty"`
	LocalDNSServer string `json:"local_dns_server,omitempty"`
}

// SessionDirectory returns the per-protocol session directory.
func SessionDirectory(protocol string) (string, error) {
	if protocol == "" {
		protocol = "atrust"
	}
	return session.Directory(protocol)
}

// ProfilePath computes the deterministic session file path for cfg.
func ProfilePath(dir string, cfg configs.Config) string {
	return session.ProfilePath(dir, strings.ToLower(cfg.ServerAddress), strconv.Itoa(cfg.ServerPort), cfg.LoginDomain, cfg.Username, cfg.Phone)
}

// OpenSession opens and validates a session store for cfg.
func OpenSession(dir string, cfg configs.Config) (*SessionHandle, error) {
	store, err := session.Open(dir, cfg.ClientDataFile, ProfilePath(dir, cfg))
	if err != nil {
		return nil, err
	}
	protocol := cfg.Protocol
	if protocol == "" {
		protocol = "atrust"
	}
	if store.Current() != nil {
		switch protocol {
		case "atrust":
			var data auth.ClientAuthData
			if err = json.Unmarshal(store.Current(), &data); err != nil {
				return nil, err
			}
			if len(data.Cookies) > 0 {
				if _, _, err := SessionGateway(cfg, data); err != nil {
					return nil, err
				}
			}
		case "easyconnect":
			var data EasyConnectSessionData
			if err = json.Unmarshal(store.Current(), &data); err != nil {
				return nil, err
			}
		}
	}
	return &SessionHandle{Store: store, Protocol: protocol}, nil
}

// HasRecoverableATrustSession reports whether a saved aTrust session file for
// cfg exists and contains non-empty cookies that can be reused without a password.
func HasRecoverableATrustSession(cfg configs.Config) bool {
	if cfg.Protocol != "atrust" {
		return false
	}
	path := cfg.ClientDataFile
	if path == "" {
		dir, err := SessionDirectory("atrust")
		if err != nil {
			return false
		}
		path = ProfilePath(dir, cfg)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var data auth.ClientAuthData
	if err := json.Unmarshal(b, &data); err != nil {
		return false
	}
	return len(data.Cookies) > 0
}

// SavedSessionPath locates the saved session file for cfg.
func SavedSessionPath(dir string, cfg configs.Config) (string, error) {
	if cfg.ClientDataFile != "" {
		return cfg.ClientDataFile, nil
	}
	if cfg.ServerAddress != "" && (cfg.Username != "" || cfg.Phone != "") {
		return ProfilePath(dir, cfg), nil
	}
	protocol := cfg.Protocol
	if protocol == "" {
		protocol = "atrust"
	}
	return session.LastSessionPath(dir, protocol)
}

// SaveEasyConnect persists an EasyConnect gateway session ID.
func (h *SessionHandle) SaveEasyConnect(cfg configs.Config, sessionID string) error {
	if sessionID == "" {
		return errors.New("cannot save an empty gateway session")
	}
	b, err := json.Marshal(EasyConnectSessionData{
		Server:         net.JoinHostPort(cfg.ServerAddress, strconv.Itoa(cfg.ServerPort)),
		SessionID:      sessionID,
		BindInterface:  cfg.BindInterface,
		AutoDetect:     cfg.AutoDetectInterface,
		LocalDNSServer: cfg.LocalDNSServer,
	})
	if err != nil {
		return err
	}
	return h.Store.Save(b)
}

// Finish logs out or retains the session on shutdown.
// Must be called only after Client.Close has joined any background workers.
func (h *SessionHandle) Finish(cfg configs.Config) bool {
	if h == nil || !h.Saved() {
		return true
	}
	if cfg.KeepSession {
		log.Printf("%s session kept. Run with -logout to end it.", cfg.Protocol)
		return true
	}
	log.Printf("Logging out of %s...", cfg.Protocol)
	if err := LogoutFile(cfg, h.Path(), h.Current()); err != nil {
		log.Printf("%s logout failed: %v. Retry with -logout -protocol %s -client-data-file %q", cfg.Protocol, err, cfg.Protocol, h.Path())
		return false
	}
	log.Printf("Saved %s session cleared.", cfg.Protocol)
	return true
}

// StopResult formats the human-readable background stop status.
func (h *SessionHandle) StopResult(cfg configs.Config, ok bool) string {
	switch {
	case !ok:
		return fmt.Sprintf("error: proxy stopped but %s logout is unconfirmed. Check logs and retry with -logout.", cfg.Protocol)
	case h == nil || !h.Saved():
		return "Background proxy stopped."
	case cfg.KeepSession:
		return fmt.Sprintf("Background proxy stopped. %s session retained (-keep-session).", cfg.Protocol)
	default:
		return fmt.Sprintf("Background proxy stopped. %s session ended or already inactive. Saved session cleared.", cfg.Protocol)
	}
}

// SessionGateway extracts and validates the gateway host/port from saved aTrust cookies.
func SessionGateway(cfg configs.Config, data auth.ClientAuthData) (string, int, error) {
	for _, c := range data.Cookies {
		if c.Name != "sid" || c.Value == "" {
			continue
		}
		u, err := url.Parse("https://" + c.Host)
		if err != nil || c.Scheme != "https" || u.Host != c.Host || u.Hostname() == "" || u.User != nil {
			return "", 0, errors.New("invalid saved gateway")
		}
		port := 443
		if u.Port() != "" {
			port, err = strconv.Atoi(u.Port())
			if err != nil || port < 1 || port > 65535 {
				return "", 0, errors.New("invalid saved port")
			}
		}
		if cfg.ServerAddress != "" && (!strings.EqualFold(cfg.ServerAddress, u.Hostname()) || cfg.ServerPort != port) {
			return "", 0, errors.New("saved aTrust session belongs to a different gateway or port")
		}
		return u.Hostname(), port, nil
	}
	return "", 0, errors.New("no saved aTrust sid")
}

// LogoutFile logs out the saved session file for cfg.Protocol.
func LogoutFile(cfg configs.Config, path string, expected []byte) error {
	provider, err := GetProvider(cfg.Protocol)
	if err != nil {
		// Default to aTrust when protocol is unset in legacy tests.
		if cfg.Protocol == "" {
			provider = aTrustProvider{}
		} else {
			return err
		}
	}
	return provider.Logout(cfg, path, expected)
}

// LogoutMatchingATrustSession logs out an aTrust session file if it matches expected.
func LogoutMatchingATrustSession(path string, expected []byte, logout func(auth.ClientAuthData, func([]auth.Cookie) error) error) error {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if expected != nil && !bytes.Equal(expected, original) {
		return errors.New("client data changed, refusing to log out another session")
	}
	var data auth.ClientAuthData
	if err = json.Unmarshal(original, &data); err != nil {
		return err
	}
	if len(data.Cookies) == 0 {
		return errors.New("no saved cookies")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(original, &fields); err != nil {
		return err
	}
	save := func(cookies []auth.Cookie) error {
		if slices.Equal(data.Cookies, cookies) {
			return nil
		}
		raw, err := json.Marshal(cookies)
		if err != nil {
			return err
		}
		fields["cookies"] = raw
		updated, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		if err = session.WritePrivateFile(path, updated, original, true); err != nil {
			return err
		}
		original = updated
		return nil
	}
	if err = logout(data, save); err != nil && !errors.Is(err, auth.ErrSessionEnded) {
		return err
	}
	for name := range fields {
		if strings.EqualFold(name, "cookies") {
			delete(fields, name)
		}
	}
	cleaned, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	if err = session.WritePrivateFile(path, cleaned, original, true); err != nil {
		return fmt.Errorf("session ended but could not clear saved cookies: %w", err)
	}
	return nil
}

// LogoutEasyConnectFile logs out an EasyConnect session file if it matches expected.
func LogoutEasyConnectFile(path string, expected []byte, logout func(EasyConnectSessionData) error) error {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	original, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if expected != nil && !bytes.Equal(expected, original) {
		return errors.New("client data changed, refusing to log out another session")
	}
	var data EasyConnectSessionData
	if err := json.Unmarshal(original, &data); err != nil || data.Server == "" || data.SessionID == "" {
		return errors.New("invalid saved easyconnect session; refusing to discard logout credentials")
	}
	if err := logout(data); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("session ended but could not remove saved session: %w", err)
	}
	return nil
}

type easyConnectProvider struct{}

func (easyConnectProvider) Name() string { return "easyconnect" }

func (easyConnectProvider) EnrichResources(cfg configs.Config, ipResources []client.IPResource, ipSet *netipx.IPSet, domainResources client.DomainResources) ([]client.IPResource, *netipx.IPSet, client.DomainResources) {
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

func (easyConnectProvider) DefaultTUNRoutes(cfg configs.Config) []string {
	if !cfg.DisableZJUConfig {
		return []string{"10.0.0.0/8"}
	}
	return nil
}

func (easyConnectProvider) Connect(ctx context.Context, cfg *configs.Config, deps ConnectDeps) (client.Client, *SessionHandle, error) {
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

func (easyConnectProvider) Logout(_ configs.Config, path string, expected []byte) error {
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

type aTrustProvider struct{}

func (aTrustProvider) Name() string { return "atrust" }

func (aTrustProvider) EnrichResources(_ configs.Config, ipResources []client.IPResource, ipSet *netipx.IPSet, domainResources client.DomainResources) ([]client.IPResource, *netipx.IPSet, client.DomainResources) {
	return ipResources, ipSet, domainResources
}

func (aTrustProvider) DefaultTUNRoutes(_ configs.Config) []string { return nil }

func (aTrustProvider) Connect(ctx context.Context, cfg *configs.Config, deps ConnectDeps) (client.Client, *SessionHandle, error) {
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

func (aTrustProvider) Logout(cfg configs.Config, path string, expected []byte) error {
	return LogoutMatchingATrustSession(path, expected, func(data auth.ClientAuthData, save func([]auth.Cookie) error) error {
		host, port, err := SessionGateway(cfg, data)
		if err != nil {
			return err
		}
		return atrustclient.Logout(host, port, data, cfg.BindInterface, cfg.AutoDetectInterface, cfg.LocalDNSServer, save)
	})
}
