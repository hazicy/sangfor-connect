package auth

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLogout(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		ok     bool
	}{
		{"success", 200, `{"code":0}`, true},
		{"expired during logout", 200, `{"code":75500002}`, true},
		{"redirect", 307, `{"code":0}`, false},
		{"http error", 403, `{"code":0}`, false},
		{"business error", 200, `{"code":1}`, false},
		{"missing code", 200, `{}`, false},
		{"invalid", 200, "not JSON", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var verified atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/passport/v1/public/authConfig":
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: "updated", Path: "/"})
					http.SetCookie(w, &http.Cookie{Name: "sid.sig", Value: "signed", Path: "/"})
					fmt.Fprint(w, `{"code":0,"data":{"isLogin":1,"csrfToken":"token"}}`)
				case "/passport/v1/user/logout":
					cookie, err := r.Cookie("sid")
					if err != nil || cookie.Value != "updated" || r.Header.Get("x-csrf-token") != "token" || r.Header.Get("x-sdp-traceid") == "" {
						t.Error("missing session headers")
					}
					if r.Method != "POST" || r.URL.Query().Get("clientType") != "SDPClient" || r.PostFormValue("type") != "client" || len(r.PostForm) != 1 {
						t.Error("wrong logout request")
					}
					if tc.status == 307 {
						w.Header().Set("Location", "/unexpected")
					}
					http.SetCookie(w, &http.Cookie{Name: "sid", MaxAge: -1, Path: "/"})
					http.SetCookie(w, &http.Cookie{Name: "sid.sig", Value: "replaced", Path: "/"})
					w.WriteHeader(tc.status)
					fmt.Fprint(w, tc.body)
				case "/passport/v1/user/onlineInfo":
					verified.Store(true)
					sid, e1 := r.Cookie("sid")
					sig, e2 := r.Cookie("sid.sig")
					if r.Method != "GET" || e1 != nil || sid.Value != "updated" || e2 != nil || sig.Value != "signed" || r.Header.Get("x-csrf-token") != "token" {
						t.Error("verification must use the pre-logout session")
					}
					fmt.Fprint(w, `{"code":75500002}`)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			s.Restore("device", "old", nil)
			if err := s.Logout(); (err == nil) != tc.ok || verified.Load() != tc.ok {
				t.Fatalf("Logout() = %v", err)
			}
		})
	}
}

func TestLogoutPreflight(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		ended  bool
	}{
		{"expired", 200, `{"code":75500002}`, true},
		{"inactive", 200, `{"code":0,"data":{"isLogin":0}}`, true},
		{"denied", 403, `{"code":75500002}`, false},
		{"unknown", 200, `{"code":0,"data":{"isLogin":2}}`, false},
		{"invalid", 200, `{}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/passport/v1/public/authConfig" {
					t.Errorf("unexpected request %s", r.URL.Path)
				}
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			s := newTLSTestSession(srv)
			s.Restore("device", "stored", nil)
			if err := s.Logout(); err == nil || errors.Is(err, ErrSessionEnded) != tc.ended {
				t.Fatalf("Logout = %v", err)
			}
		})
	}
}

func TestRestoreForLogoutGateway(t *testing.T) {
	for _, host := range []string{"vpn.example", "vpn.example:8443", "other.example:443"} {
		s := NewSession("vpn.example", nil)
		err := s.RestoreForLogout(ClientAuthData{Cookies: []Cookie{{Host: host, Scheme: "https", Name: "sid", Value: "stored"}}})
		if (err == nil) != (host == "vpn.example") {
			t.Errorf("host %s: %v", host, err)
		}
	}
}

func TestSessionReply(t *testing.T) {
	for _, tc := range []struct {
		status  int
		body    string
		expired bool
	}{
		{200, `{"code":75500002,"data":{}}`, true},
		{200, `{"code":42}`, false},
		{200, `{"data":{}}`, false},
		{503, `{"code":0}`, false},
	} {
		for _, op := range []string{"logout", "onlineInfo", "clientResource"} {
			resp := httptest.NewRecorder()
			resp.WriteHeader(tc.status)
			resp.WriteString(tc.body)
			if _, err := readSessionReply(resp.Result(), op); err == nil || errors.Is(err, ErrSessionEnded) != tc.expired {
				t.Errorf("%s %s: %v", op, tc.body, err)
			}
		}
	}
	resp := httptest.NewRecorder()
	resp.WriteString(`{"code":0}` + strings.Repeat(" ", 1<<20) + "!")
	if _, err := readSessionReply(resp.Result(), "logout"); err == nil {
		t.Fatal("accepted truncated response")
	}
}

func TestSessionEndpointsRejectIncompleteSuccess(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{
		{200, `{"data":{"username":"test"}}`},
		{403, `{"code":0,"data":{"username":"test"}}`},
		{200, `{"code":75500002,"data":{}}`},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		}))
		s := newTLSTestSession(srv)
		if _, err := s.authCheck(); err == nil {
			t.Error("authCheck accepted invalid response")
		}
		if _, err := s.onlineInfo(); err == nil {
			t.Error("onlineInfo accepted invalid response")
		}
		if _, err := s.ClientResource(); err == nil {
			t.Error("clientResource accepted invalid response")
		}
		srv.Close()
	}
}
