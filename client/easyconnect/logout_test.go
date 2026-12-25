package easyconnect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hazicy/sangfor-connect/internal/hardid"
)

func TestLoginHIDSubmitsOfficialHID(t *testing.T) {
	// Values observed in ECAgent.log on a real install (macOS 7.6.7).
	const wantHID = "AEE67FFFA4950D79A82D8ADEB5500F26"
	const wantMAC = "10-9f-41-df-b2-e3"
	const wantHost = "SGF6aSdzIE1hYwo="

	var gotForm map[string]string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/por/hardid.csp":
			_, _ = w.Write([]byte("<Auth><ErrorCode>1</ErrorCode></Auth>"))
		case "/por/login_hid.csp":
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse form: %v", err)
			}
			gotForm = map[string]string{
				"hid":        r.PostForm.Get("hid"),
				"hostname":   r.PostForm.Get("hostname"),
				"macaddress": r.PostForm.Get("macaddress"),
				"ignore":     r.PostForm.Get("ignore"),
			}
			_, _ = w.Write([]byte("<Auth><Result>1</Result><TwfID>new-session</TwfID></Auth>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := NewClient(Options{Server: strings.TrimPrefix(server.URL, "https://")})
	client.collectHardID = func(string) (hardid.Info, error) {
		return hardid.Info{
			HID:      wantHID,
			MAC:      wantMAC,
			HostName: wantHost,
			DeviceID: "62586EDC44B4CE498B6758BDA8B99496",
			Raw:      "62586EDC44B4CE498B6758BDA8B99496|" + wantMAC + "|" + wantHost,
		}, nil
	}
	defer client.Close()

	if err := client.loginHID(); err != nil {
		t.Fatalf("loginHID: %v", err)
	}

	if got := gotForm["hid"]; got != wantHID {
		t.Errorf("hid = %q, want %q", got, wantHID)
	}
	if got := gotForm["macaddress"]; got != wantMAC {
		t.Errorf("macaddress = %q, want %q", got, wantMAC)
	}
	if got := gotForm["hostname"]; got != wantHost {
		t.Errorf("hostname = %q, want %q", got, wantHost)
	}
	if got := gotForm["ignore"]; got != "0" {
		t.Errorf("ignore = %q, want 0", got)
	}
	if got := client.SessionID(); got != "new-session" {
		t.Errorf("SessionID = %q, want new-session", got)
	}
}

func TestLogoutSendsSessionToGateway(t *testing.T) {
	cases := []struct {
		status  int
		wantErr bool
	}{
		{http.StatusOK, false},
		{http.StatusNoContent, false},
		// The gateway redirects to the login portal once the session is gone.
		{http.StatusFound, false},
		{http.StatusForbidden, true},
		{http.StatusInternalServerError, true},
	}
	for _, tc := range cases {
		status := tc.status
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cookie, err := r.Cookie("TWFID")
			if r.Method != http.MethodPost || r.URL.Path != "/por/logout.csp" || err != nil || cookie.Value != "test-session" {
				t.Error("logout did not send the expected request")
			}
			if got := r.URL.Query().Get("twfid"); got != "test-session" {
				t.Errorf("twfid query = %q, want test-session", got)
			}
			if got := r.URL.Query().Get("language"); got == "" {
				t.Error("logout did not send a language query parameter")
			}
			w.WriteHeader(status)
		}))
		client := NewClient(Options{Server: strings.TrimPrefix(server.URL, "https://"), SessionID: "test-session"})
		err := client.Logout(context.Background())
		client.Close()
		server.Close()
		if (err != nil) != tc.wantErr {
			t.Fatalf("HTTP %d: logout error = %v", status, err)
		}
	}
}
