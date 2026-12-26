package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"

	"github.com/hazicy/sangfor-connect/internal/log"
)

// Logout ends a saved session without starting an interactive login.
func (s Session) Logout() error {
	return s.LogoutWithCheckpoint(nil)
}

// LogoutWithCheckpoint records any rotated cookies before the logout POST,
// so an interrupted request can still be retried.
func (s Session) LogoutWithCheckpoint(save func([]Cookie) error) error {
	// Keep the cookie jar, but never forward session headers to a redirect target.
	client := *s.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.client = &client
	if _, err := s.Snapshot(); err != nil {
		return fmt.Errorf("no saved sid for this server: %w", err)
	}
	snapshot, err := s.Refresh(s.ctx)
	if err != nil {
		if errors.Is(err, ErrSessionEnded) {
			log.Debug("aTrust authConfig: session already inactive. Skipping logout POST.")
		}
		return fmt.Errorf("check saved session: %w", err)
	}
	if save != nil {
		if err := save(snapshot.Cookies); err != nil {
			return fmt.Errorf("save refreshed session: %w", err)
		}
	}
	endpoint := s.baseURL + "/passport/v1/user/logout?" + WithSharedParams(nil).Encode()
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader("type=client"))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	log.Debug("Perform POST /passport/v1/user/logout")
	resp, err := s.request(req)
	if err != nil {
		return fmt.Errorf("logout POST: %w", err)
	}
	_, err = readSessionReply(resp, "logout")
	resp.Body.Close()
	switch {
	case errors.Is(err, ErrSessionEnded):
		log.Debugf("aTrust logout POST: HTTP %d, session already inactive (code %d)", resp.StatusCode, sessionExpiredCode)
	case err != nil:
		return err
	default:
		log.Debugf("aTrust logout POST: HTTP %d, code 0. Verifying session.", resp.StatusCode)
	}

	// A logout response may delete or replace the SID. Probe with the exact
	// credentials from before the POST, isolated from its Set-Cookie headers.
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		return err
	}
	s.Restore(s.deviceID, "", snapshot.Cookies)
	if restored, err := s.Snapshot(); err != nil || restored.SID != snapshot.SID {
		return fmt.Errorf("cannot verify logout with the original session")
	}
	_, err = s.onlineInfo()
	switch {
	case errors.Is(err, ErrSessionEnded):
		log.Debugf("aTrust logout verified: onlineInfo returned code %d.", sessionExpiredCode)
		return nil
	case err != nil:
		return fmt.Errorf("aTrust logout unconfirmed: %w", err)
	default:
		return fmt.Errorf("aTrust logout unconfirmed: onlineInfo still accepts the session (code 0)")
	}
}

// The gateway also returns HTTP 200 for expired sessions and business errors.
func readSessionReply(resp *http.Response, operation string) ([]byte, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s HTTP %d", operation, resp.StatusCode)
	}
	var reader io.Reader = resp.Body
	const maxLogoutBody = 1 << 20
	if operation == "logout" {
		reader = io.LimitReader(reader, maxLogoutBody+1)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if operation == "logout" && len(body) > maxLogoutBody {
		return nil, fmt.Errorf("logout response too large")
	}
	var result struct {
		Code *int `json:"code"`
	}
	if json.Unmarshal(body, &result) != nil || result.Code == nil {
		return nil, fmt.Errorf("%s response missing valid code", operation)
	}
	switch *result.Code {
	case 0:
		return body, nil
	case sessionExpiredCode:
		return nil, fmt.Errorf("%w: %s code %d", ErrSessionEnded, operation, *result.Code)
	default:
		return nil, fmt.Errorf("%s failed with code %d", operation, *result.Code)
	}
}
