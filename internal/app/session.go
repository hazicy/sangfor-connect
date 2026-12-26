package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/hazicy/sangfor-connect/client/atrust/auth"
	"github.com/hazicy/sangfor-connect/configs"
	"github.com/hazicy/sangfor-connect/internal/session"
	"github.com/hazicy/sangfor-connect/log"
)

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
