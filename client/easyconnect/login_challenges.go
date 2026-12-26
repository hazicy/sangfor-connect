package easyconnect

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/pquerna/otp/totp"
)

// loginHID completes the "auth/hid" stage, which some gateways require after the
// password stage: the client proves it is a known machine by submitting the
// Sangfor hardware fingerprint (see internal/hardid).
//
// The official client performs, with the TWFID obtained from login_psw.csp:
//
//	GET  /por/hardid.csp?manual_submit=1&apiversion=1
//	POST /por/login_hid.csp?manual_submit=1&apiversion=1  (hid/hostname/macaddress/ignore)
//
// and the response carries the new TWFID.
func (c *Client) loginHID() error {
	c.resolveHardID()
	if c.hardID == "" {
		return errors.New("HID login required but the hardware fingerprint is unavailable")
	}

	// Ask the gateway about the hardid auth type; failures are not fatal, the
	// official client only uses this to display an admin hint.
	configAddr := "https://" + c.server + "/por/hardid.csp?manual_submit=1&apiversion=1"
	log.Printf("HID config request: %s", configAddr)

	configReq, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, configAddr, nil)
	if err != nil {
		return err
	}
	c.setCookieHeader(configReq)
	configReq.Header.Set("User-Agent", userAgent())

	configResp, err := c.httpClient.Do(configReq)
	if err != nil {
		log.Printf("HID config request failed: %v", err)
	} else {
		configBody, _ := io.ReadAll(configResp.Body)
		_ = configResp.Body.Close()
		log.DebugPrintf("HID config response: %s", string(configBody))
	}

	addr := "https://" + c.server + "/por/login_hid.csp?manual_submit=1&apiversion=1"
	log.Printf("HID login request: %s", addr)

	form := url.Values{
		// The official macOS client submits the 32 char UPPER(MD5(deviceID))
		// as "hid" (ECAgent GETHARDID reply), e.g.
		//   {"hid":"AEE67FFF...0F26","hostName":"SGF6...","macAddress":"10-9f-..."}
		"hid":        {c.hardID},
		"hostname":   {c.hardIDHost},
		"macaddress": {c.hardIDMAC},
		"ignore":     {"0"},
	}

	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", userAgent())
	c.setCookieHeader(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, resp.Body); err != nil {
		return err
	}

	log.DebugPrintln("Response:", buf.String())

	if !strings.Contains(buf.String(), "<Result>1</Result>") {
		return errors.New("HID login failed: " + buf.String())
	}

	if twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes()); twfIDMatch != nil {
		c.twfID = string(twfIDMatch[1])
	}

	log.Printf("HID login succeeded")

	return nil
}

func (c *Client) loginSMS() error {
	addr := "https://" + c.server + "/por/login_sms.csp?apiversion=1"
	log.Printf("SMS request: %s", addr)
	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, nil)
	if err != nil {
		return err
	}
	c.setCookieHeader(req)
	req.Header.Set("User-Agent", userAgent())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	log.DebugPrintf("SMS request response: %s", buf.String())

	if !strings.Contains(buf.String(), "验证码已发送到您的手机") && !strings.Contains(buf.String(), "请输入验证码：") && !strings.Contains(buf.String(), "<USER_PHONE>") {
		return errors.New("unexpected SMS response: " + buf.String())
	}

	log.Printf("SMS code is sent or still valid")

	codeResponse, err := c.challengeHandler.HandleCodeChallenge(authchallenge.CodeChallenge{
		Kind:    authchallenge.CodeSMS,
		Message: "Please enter your SMS code:",
	})
	if err != nil {
		return fmt.Errorf("complete EasyConnect SMS challenge: %w", err)
	}
	addr = "https://" + c.server + "/por/login_sms1.csp?apiversion=1"
	log.Printf("SMS Request: %s", addr)
	form := url.Values{
		"svpn_inputsms": {codeResponse.Code},
	}

	req, err = http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	c.setCookieHeader(req)
	req.Header.Set("User-Agent", userAgent())

	resp, err = c.httpClient.Do(req)
	if err != nil {
		return err
	}

	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	log.DebugPrintf("SMS verification response: %s", buf.String())

	if !strings.Contains(buf.String(), "Auth sms suc") && !strings.Contains(buf.String(), "欢迎访问") {
		return errors.New("SMS code verification failed: " + buf.String())
	}

	twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())
	if twfIDMatch != nil {
		c.twfID = string(twfIDMatch[1])
	}
	log.Print("SMS code verification success")

	return nil
}

func (c *Client) loginTOTP() error {
	var totpCode string
	var err error
	if c.totpSecret == "" {
		challenge := authchallenge.CodeChallenge{
			Kind:    authchallenge.CodeTOTP,
			Message: "Please enter your TOTP code:",
		}
		var response authchallenge.CodeResponse
		response, err = c.challengeHandler.HandleCodeChallenge(challenge)
		totpCode = response.Code
	} else {
		totpCode, err = totp.GenerateCode(c.totpSecret, time.Now())
		log.Println("Generated TOTP code")
	}
	if err != nil {
		return err
	}

	addr := "https://" + c.server + "/por/login_token.csp"
	log.Printf("TOTP Request: %s", addr)
	form := url.Values{
		"svpn_inputtoken": {totpCode},
	}
	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	c.setCookieHeader(req)
	req.Header.Set("User-Agent", userAgent())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	if !strings.Contains(buf.String(), "Totp auth succ") {
		return errors.New("TOTP verification failed: " + buf.String())
	}

	c.twfID = string(regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())[1])
	log.Print("TOTP verification success")

	return nil
}

func (c *Client) loginCert() error {
	addr := "https://" + c.server + "/com/server.crt"
	log.Printf("Get server cert: %s", addr)
	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, nil)
	if err != nil {
		return err
	}
	c.setCookieHeader(req)
	req.Header.Set("User-Agent", userAgent())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	caCertPool := x509.NewCertPool()
	ok := caCertPool.AppendCertsFromPEM(buf.Bytes())
	if !ok {
		return errors.New("failed to parse server certificate")
	}

	c.setHTTPTransport(&tls.Config{
		InsecureSkipVerify: true,
		Renegotiation:      tls.RenegotiateOnceAsClient,
		Certificates:       []tls.Certificate{c.tlsCert},
		RootCAs:            caCertPool,
	})

	addr = "https://" + c.server + "/por/login_cert.csp?anti_replay=1&encrypt=1&type=cs"
	log.Printf("Cert Request: %s", addr)
	req, err = http.NewRequestWithContext(c.lifecycleCtx, http.MethodPost, addr, nil)
	if err != nil {
		return err
	}
	c.setCookieHeader(req)
	req.Header.Set("User-Agent", userAgent())

	resp, err = c.httpClient.Do(req)
	if err != nil {
		return err
	}

	buf.Reset()
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	response := buf.String()
	certSuccess := strings.Contains(response, "<Result>1</Result>") ||
		strings.Contains(response, "Login successfully") ||
		strings.Contains(response, "Auth cert suc")
	if !certSuccess {
		return errors.New("Cert verification failed: " + response)
	}

	twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())
	if twfIDMatch != nil {
		c.twfID = string(twfIDMatch[1])
	}

	if strings.Contains(response, "<pwpErrorCode>16</pwpErrorCode>") {
		log.Print("Cert verification success (server returned pwpErrorCode=16, profile redirect ignored)")
	} else {
		log.Print("Cert verification success")
	}

	return nil
}
