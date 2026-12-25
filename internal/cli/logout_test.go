package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hazicy/sangfor-connect/client/atrust/auth"
	"github.com/hazicy/sangfor-connect/internal/app"
)

func TestSavedLogout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")
	original := `{"future":true,"cookies":[{"name":"sid","value":"secret"}],"device_id":"abc","mac_addresses":["mac"]}`
	for _, mode := range []string{"failure", "changed", "expired", "success"} {
		t.Run(mode, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(original), 0600); err != nil {
				t.Fatal(err)
			}
			err := app.LogoutMatchingATrustSession(path, nil, func(data auth.ClientAuthData, _ func([]auth.Cookie) error) error {
				if len(data.Cookies) != 1 {
					t.Fatal("missing cookies")
				}
				switch mode {
				case "expired":
					return auth.ErrSessionEnded
				case "failure":
					return auth.ErrSessionInvalid
				case "changed":
					return os.WriteFile(path, []byte("{}"), 0600)
				}
				return nil
			})
			if (err == nil) != (mode == "success" || mode == "expired") {
				t.Fatal("unexpected result", err)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "failure":
				if string(b) != original {
					t.Error("changed on failure")
				}
			case "changed":
				if string(b) != "{}" {
					t.Error("overwrote new session")
				}
			case "success", "expired":
				var extra struct {
					Future bool `json:"future"`
				}
				if json.Unmarshal(b, &extra) != nil || !extra.Future {
					t.Error("lost unknown fields")
				}
				var d auth.ClientAuthData
				if json.Unmarshal(b, &d) != nil || len(d.Cookies) != 0 || d.DeviceID != "abc" || len(d.MACAddresses) != 1 || d.MACAddresses[0] != "mac" {
					t.Error("incorrect cleanup")
				}
			}
		})
	}
}

func TestLogoutOptions(t *testing.T) {
	opts, _, err := loadStartupOptions([]string{"-logout", "-protocol", "atrust", "-client-data-file", "data.json"}, func() []string { return nil })
	if err != nil || !opts.Logout || opts.Config.ClientDataFile != "data.json" {
		t.Fatal("logout flags", err)
	}
	if _, _, err := loadStartupOptions([]string{"-logout", "-trust-device"}, func() []string { return nil }); err == nil {
		t.Error("accepted conflicting actions")
	}
}
