package auth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hazicy/sangfor-connect/log"
)

func (s *Session) ServerVersionInfo() ([]byte, error) {
	log.Println("Perform GET /public/manifest")

	req, err := http.NewRequest(http.MethodGet, s.baseURL+"/public/manifest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aTrust server manifest returned HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if _, err := ParseServerVersionInfo(body); err != nil {
		return nil, err
	}
	log.DebugPrintf("Received server manifest: %s", string(body))
	return body, nil
}

const sessionExpiredCode = 75500002

// ErrSessionEnded requires an explicit gateway response. Transport errors,
// rejected requests and missing local cookies do not justify deleting a session.
var ErrSessionEnded = fmt.Errorf("%w: gateway reports no active session", ErrSessionInvalid)

func (s *Session) authConfig(mod, needTicket bool) (int, []AuthInfo, error) {
	return s.authConfigContext(context.Background(), mod, needTicket, false)
}

func (s *Session) authConfigContext(ctx context.Context, mod, needTicket, refresh bool) (int, []AuthInfo, error) {
	log.Println("Perform GET /passport/v1/public/authConfig")

	params := WithSharedParams(nil)
	if mod {
		params.Set("mod", "1")
	}
	if needTicket {
		params.Set("needTicket", "1")
	} else if refresh {
		params.Set("needTicket", "0")
	}

	u := s.baseURL + "/passport/v1/public/authConfig"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+params.Encode(), nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return 0, nil, err
	}

	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return 0, nil, fmt.Errorf("%w: authConfig HTTP %d", ErrSessionInvalid, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, nil, fmt.Errorf("authConfig HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}

	var re struct {
		Code *int `json:"code"`
		Data struct {
			AuthServerInfoList []AuthInfo `json:"authServerInfoList"`
			IsLogin            *int       `json:"isLogin"`
			CSRF               string     `json:"csrfToken"`
			Security           struct {
				CSRF string `json:"csrfToken"`
			} `json:"security"`
			PubKey         string             `json:"pubKey"`
			PubKeyExp      string             `json:"pubKeyExp"`
			AntiReplayRand string             `json:"antiReplayRand"`
			AntiMITM       antiMITMAttackData `json:"antiMITMAttackData"`
		} `json:"data"`
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return 0, nil, err
	}
	if re.Code != nil && *re.Code != 0 {
		if *re.Code == sessionExpiredCode {
			return 0, nil, fmt.Errorf("%w: authConfig code %d", ErrSessionEnded, *re.Code)
		}
		if *re.Code == 10000004 {
			return 0, nil, fmt.Errorf("%w: authConfig code %d", ErrSessionInvalid, *re.Code)
		}
		return 0, nil, fmt.Errorf("authConfig failed with code %d", *re.Code)
	}
	if refresh && (re.Code == nil || re.Data.IsLogin == nil) {
		return 0, nil, fmt.Errorf("authConfig response missing code or isLogin")
	}
	if refresh && *re.Data.IsLogin == 0 {
		return 0, nil, ErrSessionEnded
	}
	if refresh && *re.Data.IsLogin != 1 {
		return 0, nil, ErrSessionInvalid
	}
	responseCSRFToken := re.Data.CSRF
	if responseCSRFToken == "" {
		responseCSRFToken = re.Data.Security.CSRF
	}
	if len(re.Data.AntiMITM.raw) != 0 {
		if err := s.checkAntiMITMAuthConfig(ctx, resp, re.Data.AntiMITM, responseCSRFToken); err != nil {
			// Official desktop and Android clients report this through their
			// event/UI layer, but their authentication callers continue.
			log.Printf("aTrust anti-MITM check failed: %v", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}

	s.csrfToken = responseCSRFToken
	s.pubKey = re.Data.PubKey
	s.pubKeyExp = re.Data.PubKeyExp
	s.antiReplayRand = re.Data.AntiReplayRand
	s.signKey = sangforSignatureKey(re.Data.AntiMITM)

	isLogin := 0
	if re.Data.IsLogin != nil {
		isLogin = *re.Data.IsLogin
	}
	return isLogin, re.Data.AuthServerInfoList, nil
}

func (s *Session) checkAntiMITMAuthConfig(ctx context.Context, resp *http.Response, data antiMITMAttackData, csrfToken string) error {
	if err := verifySangforChallenge(data); err != nil {
		return err
	}
	if err := verifySangforMITMSignature(data); err != nil {
		return err
	}
	if data.Enable != 1 {
		return nil
	}
	if resp.TLS == nil {
		return fmt.Errorf("aTrust anti-MITM verification failed: response was not received over TLS")
	}
	if err := verifySangforCertificateIdentity(resp.TLS.PeerCertificates, data); err != nil {
		return err
	}
	if data.AntiMITMRequest {
		return nil
	}
	return s.performAntiMITMRequestContext(ctx, data, csrfToken)
}

func (s *Session) performAntiMITMRequest(data antiMITMAttackData, csrfToken string) error {
	return s.performAntiMITMRequestContext(context.Background(), data, csrfToken)
}

func (s *Session) performAntiMITMRequestContext(ctx context.Context, data antiMITMAttackData, csrfToken string) error {
	nonce, err := sangforNonce()
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: generate nonce: %w", err)
	}
	payload := []byte(fmt.Sprintf("\n            {\n                \"nonce\": \"%s\",\n                \"ticket\": \"%s\"\n            }\n        ", nonce, data.Ticket))

	params := WithSharedParams(nil)
	if s.deviceID != "" {
		params.Set("mobileId", s.deviceID)
	}
	u := s.baseURL + "/controller/v1/public/antiMITMRequest"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u+"?"+params.Encode(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-csrf-token", csrfToken)
	req.Header.Set("x-sdp-rid", s.rid)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("aTrust anti-MITM request failed with HTTP status %d", resp.StatusCode)
	}

	var result struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Nonce          string `json:"nonce"`
			AntiMITMEnable int    `json:"antiMITMEnable"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("aTrust anti-MITM request failed: invalid response: %w", err)
	}
	if result.Data.Nonce != nonce {
		return fmt.Errorf("aTrust anti-MITM request nonce mismatch")
	}
	if result.Code == 10000004 {
		return fmt.Errorf("aTrust anti-MITM request denied: session not found")
	}
	if result.Code == 10000008 {
		return fmt.Errorf("aTrust anti-MITM request detected a MITM attack")
	}

	expected := sangforHMAC(sangforSignatureKey(data), body)
	actual := strings.ToUpper(resp.Header.Get("X-Response-Sig"))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fmt.Errorf("aTrust anti-MITM response signature mismatch")
	}
	return nil
}

func (s *Session) reportEnv() error {
	log.Println("Perform POST /controller/v1/public/reportEnv")

	u := s.baseURL + "/controller/v1/public/reportEnv"

	if s.ticket == "" {
		return fmt.Errorf("ticket is empty")
	}

	payload := map[string]interface{}{
		"ticket":   s.ticket,
		"deviceId": s.deviceID,
		"env": map[string]interface{}{
			"endpoint": map[string]interface{}{
				"device_id": s.deviceID,
				"device": map[string]interface{}{
					"type": "browser",
				},
				"mac_addresses": s.macAddresses,
			},
		},
	}
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", u+"?"+WithSharedParams(nil).Encode(), bytes.NewReader(body))
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	req.Header.Set("X-Request-Sig", sangforHMAC(s.signKey, append([]byte("/controller/v1/public/reportEnv?"+WithSharedParams(nil).Encode()), body...)))

	resp, err := s.request(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, _ = io.ReadAll(resp.Body)

	var re struct {
		Code int `json:"code"`
	}

	err = json.Unmarshal(body, &re)
	if err != nil {
		return err
	}

	if re.Code != 0 {
		log.Printf("reportEnv failed with code %d", re.Code)
		return fmt.Errorf("reportEnv failed with code %d", re.Code)
	}

	return nil
}

func (s *Session) onlineInfo() (string, error) {
	log.Println("Perform GET /passport/v1/user/onlineInfo")

	u := s.baseURL + "/passport/v1/user/onlineInfo"
	req, _ := http.NewRequest("GET", u+"?"+WithSharedParams(nil).Encode(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := readSessionReply(resp, "onlineInfo")
	if err != nil {
		return "", err
	}
	var re struct {
		Data struct {
			Username string `json:"username"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &re); err != nil {
		return "", err
	}
	if re.Data.Username == "" {
		return "", fmt.Errorf("onlineInfo missing username")
	}
	return re.Data.Username, nil
}

func (s *Session) ClientResource() ([]byte, error) {
	log.Println("Perform POST /controller/v1/user/clientResource")

	u := s.baseURL + "/controller/v1/user/clientResource"
	payload := map[string]interface{}{
		"resourceType": map[string]interface{}{
			"sdpPolicy":       struct{}{},
			"appList":         struct{}{},
			"favoriteAppList": struct{}{},
			"featureCenter":   struct{}{},
			"uemSpace": map[string]interface{}{
				"params": map[string]string{"action": "login"},
			},
		},
	}
	bdy, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", u+"?"+WithSharedParams(nil).Encode(), bytes.NewReader(bdy))
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return readSessionReply(resp, "clientResource")
}

func (s *Session) checkCode() ([]byte, error) {
	log.Println("Perform GET /passport/v1/public/checkCode")

	u := s.baseURL + "/passport/v1/public/checkCode"
	params := WithSharedParams(url.Values{
		"rnd": {strconv.FormatInt(time.Now().UnixMilli(), 10)},
	})
	req, _ := http.NewRequest("GET", u+"?"+params.Encode(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "image/webp,image/apng,image/*,*/*;q=0.8")

	resp, err := s.request(req)
	if err != nil {
		return nil, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	body, _ := io.ReadAll(resp.Body)
	log.DebugPrintf("Received check code image: %d bytes", len(body))

	return body, nil
}

func parsePortalTicketFromRedirect(redirectLocation, baseHost string) (string, error) {
	redirectURL, err := url.Parse(redirectLocation)
	if err != nil {
		return "", err
	}
	if redirectURL.Scheme != "https" {
		return "", fmt.Errorf("invalid redirect url: scheme not https")
	}
	if redirectURL.Host != baseHost {
		return "", fmt.Errorf("invalid redirect url: host not match")
	}
	if redirectURL.Path != "/portal/shortcut.html" {
		return "", fmt.Errorf("invalid redirect url: path not match")
	}
	queries := redirectURL.Query()
	if queries.Get("data") == "" {
		return "", fmt.Errorf("invalid redirect url: data not found")
	}

	var tk struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal([]byte(queries.Get("data")), &tk); err != nil {
		return "", err
	}
	if tk.Ticket == "" {
		return "", fmt.Errorf("invalid portal data: ticket not found")
	}
	return tk.Ticket, nil
}
