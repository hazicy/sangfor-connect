package easyconnect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/log"
	"github.com/pquerna/otp/totp"
	utls "github.com/refraction-networking/utls"
)

var errSMSRequired = errors.New("SMS code required")

// cookieHeader returns the cookies the official client keeps in its browser:
// TWFID plus the HID device fingerprint (SSL_REMOTE_MAC / SSL_REMOTE_HOST),
// which is how EasyConnect binds a session to a machine.
func (c *Client) cookieHeader() string {
	c.sessionMu.RLock()
	twfID := c.twfID
	c.sessionMu.RUnlock()
	cookie := "TWFID=" + twfID
	if c.hardIDMAC != "" {
		cookie += "; SSL_REMOTE_MAC=" + c.hardIDMAC
	}
	if c.hardIDHost != "" {
		cookie += "; SSL_REMOTE_HOST=" + c.hardIDHost
	}

	return cookie
}

func (c *Client) setCookieHeader(req *http.Request) {
	req.Header.Set("Cookie", c.cookieHeader())
}

var errTOTPRequired = errors.New("TOTP required")
var errCertRequired = errors.New("cert required")
var errHIDRequired = errors.New("HID login required")
var errNotFound = errors.New("not found")

func (c *Client) requestTwfID(graphCodeFile string) error {
	err := c.loginAuthAndPsw(graphCodeFile)
	if err != nil {
		if errors.Is(err, errSMSRequired) {
			err = c.loginSMS()
			if err != nil {
				return err
			}
		} else if errors.Is(err, errTOTPRequired) {
			err = c.loginTOTP()
			if err != nil {
				return err
			}
		} else if errors.Is(err, errCertRequired) {
			err = c.loginCert()
			if err != nil {
				return err
			}
		} else if errors.Is(err, errHIDRequired) {
			err = c.loginHID()
			if err != nil {
				return err
			}
		} else {
			return err
		}
	}

	return nil
}

func (c *Client) loginAuthAndPsw(graphCodeFile string) error {
	// First we request the TwfID from server
	addr := "https://" + c.server + "/por/login_auth.csp?apiversion=1"
	log.Printf("Request: %s", addr)

	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}

	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	var buf bytes.Buffer
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return err
	}

	log.DebugPrintln("Response:", buf.String())

	vpnMatch := regexp.MustCompile(`<VPNVERSION>(.*)</VPNVERSION>`).FindSubmatch(buf.Bytes())
	if vpnMatch != nil {
		log.Printf("VPN server version: %s", string(vpnMatch[1]))
	}

	c.twfID = string(regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())[1])

	rsaKey := string(regexp.MustCompile(`<RSA_ENCRYPT_KEY>(.*)</RSA_ENCRYPT_KEY>`).FindSubmatch(buf.Bytes())[1])
	log.Printf("RSA key: %s", rsaKey)

	rsaExpMatch := regexp.MustCompile(`<RSA_ENCRYPT_EXP>(.*)</RSA_ENCRYPT_EXP>`).FindSubmatch(buf.Bytes())
	rsaExp := ""
	if rsaExpMatch != nil {
		rsaExp = string(rsaExpMatch[1])
	} else {
		log.Printf("Warning: No RSA_ENCRYPT_EXP, using default")
		rsaExp = "65537"
	}
	log.Printf("RSA exp: %s", rsaExp)

	csrfMatch := regexp.MustCompile(`<CSRF_RAND_CODE>(.*)</CSRF_RAND_CODE>`).FindSubmatch(buf.Bytes())
	csrfCode := ""
	password := c.password
	if csrfMatch != nil {
		csrfCode = string(csrfMatch[1])
		log.Printf("CSRF Code: %s", csrfCode)
		password += "_" + csrfCode
	} else {
		log.Printf("Warning: No CSRF rand code")
	}

	pubKey := rsa.PublicKey{}
	pubKey.E, _ = strconv.Atoi(rsaExp)
	modulus := big.Int{}
	modulus.SetString(rsaKey, 16)
	pubKey.N = &modulus

	encryptedPassword, err := rsa.EncryptPKCS1v15(rand.Reader, &pubKey, []byte(password))
	if err != nil {
		return err
	}
	encryptedPasswordHex := hex.EncodeToString(encryptedPassword)

	rndImgMatch := regexp.MustCompile(`<RndImg>(.*)</RndImg>`).FindSubmatch(buf.Bytes())[1]
	rndImg := "0"
	if rndImgMatch != nil {
		rndImg = string(rndImgMatch)
	}

	randCode := ""
	if rndImg == "1" {
		addr = "https://" + c.server + "/por/rand_code.csp?apiversion=1"
		log.Printf("Request: %s", addr)
		req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
		if err != nil {
			return err
		}
		c.setCookieHeader(req)
		req.Header.Set("User-Agent", userAgent())

		resp, err = c.httpClient.Do(req)
		if err != nil {
			return err
		}
		captchaImage, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return readErr
		}

		challenge := authchallenge.TextCaptchaChallenge{
			Image:      captchaImage,
			OutputPath: graphCodeFile,
			Message:    "Please enter rand code:",
		}
		captchaResponse, err := c.challengeHandler.HandleTextCaptcha(challenge)
		if err != nil {
			return fmt.Errorf("complete EasyConnect captcha challenge: %w", err)
		}
		if err := challenge.Validate(captchaResponse); err != nil {
			return fmt.Errorf("invalid EasyConnect captcha response: %w", err)
		}
		randCode = captchaResponse.Code
	}

	addr = "https://" + c.server + "/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs"
	log.Printf("Request: %s", addr)

	form := url.Values{
		"svpn_rand_code":    {randCode},
		"mitm":              {""},
		"svpn_req_randcode": {csrfCode},
		"svpn_name":         {c.username},
		"svpn_password":     {encryptedPasswordHex},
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

	if strings.Contains(buf.String(), "<NextService>auth/sms</NextService>") || strings.Contains(buf.String(), "<NextAuth>2</NextAuth>") {
		log.Print("SMS code required")

		return errSMSRequired
	}

	if strings.Contains(buf.String(), "<NextService>auth/token</NextService>") || strings.Contains(buf.String(), "<NextAuth>7</NextAuth>") {
		log.Print("TOTP required")

		return errTOTPRequired
	}

	if strings.Contains(buf.String(), "<NextAuth>0</NextAuth>") {
		log.Print("Cert required")

		return errCertRequired
	}

	if strings.Contains(buf.String(), "<NextService>auth/hid</NextService>") || strings.Contains(buf.String(), "<NextAuth>4</NextAuth>") {
		log.Print("HID (hardware id) login required")

		return errHIDRequired
	}

	if strings.Contains(buf.String(), "<NextAuth>-1</NextAuth>") || !strings.Contains(buf.String(), "<NextAuth>") {
		log.Print("No NextAuth found")
	} else {
		return errors.New("Not implemented auth: " + buf.String())
	}

	if !strings.Contains(buf.String(), "<Result>1</Result>") {
		return errors.New("Login failed: " + buf.String())
	}

	twfIDMatch := regexp.MustCompile(`<TwfID>(.*)</TwfID>`).FindSubmatch(buf.Bytes())
	if twfIDMatch != nil {
		c.twfID = string(twfIDMatch[1])
	}

	log.Printf("TWFID has been authorized")

	return nil
}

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

func (c *Client) requestConfig() (string, error) {
	addr := "https://" + c.server + "/por/conf.csp"
	log.Printf("Request: %s", addr)

	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
	if err != nil {
		return "", err
	}
	c.setCookieHeader(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return "", err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	return buf.String(), nil
}

// requestUpdateSession pings /por/update_session.csp to keep the server-side
// session alive. The official EasyConnect client calls this periodically;
// without it, sangfor servers with strict idle policies (e.g. HUST) close
// the session, which the tunnel layer surfaces as a "broken pipe" →
// "unexpected handshake reply" kick cascade.
func (c *Client) requestUpdateSession(ctx context.Context) error {
	u := url.URL{
		Scheme: "https",
		Host:   c.server,
		Path:   "/por/update_session.csp",
	}
	q := url.Values{}
	q.Set("twfid", c.SessionID())
	q.Set("apiversion", "1")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return err
	}
	c.setCookieHeader(req)
	req.Header.Set("User-Agent", userAgent())

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusNotFound {
			return errNotFound
		}
		return fmt.Errorf("update_session: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// Successful body looks like:
	//   <Auth><Message>success</Message><ErrorCode>1</ErrorCode><TwfID>...</TwfID></Auth>
	var reply struct {
		Message   string `xml:"Message"`
		ErrorCode string `xml:"ErrorCode"`
		TwfID     string `xml:"TwfID"`
	}
	if err := xml.Unmarshal(body, &reply); err != nil {
		return fmt.Errorf("update_session: parse reply: %w", err)
	}
	if reply.Message != "success" || reply.ErrorCode != "1" {
		return fmt.Errorf("update_session: unexpected reply message=%q error_code=%q", reply.Message, reply.ErrorCode)
	}
	c.adoptTwfID(reply.TwfID)
	return nil
}

func (c *Client) requestResources() (string, error) {
	addr := "https://" + c.server + "/por/rclist.csp"
	log.Printf("Request: %s", addr)

	req, err := http.NewRequestWithContext(c.lifecycleCtx, http.MethodGet, addr, nil)
	if err != nil {
		return "", err
	}
	c.setCookieHeader(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	_, err = io.Copy(&buf, resp.Body)
	if err != nil {
		return "", err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)

	return buf.String(), nil
}

func (c *Client) requestToken() error {
	ctx, cancel := c.rawRequestContext()
	defer cancel()
	dialConn, err := c.dialContext(ctx, "tcp", c.server)
	if err != nil {
		return err
	}
	defer func(dialConn net.Conn) {
		_ = dialConn.Close()
	}(dialConn)
	conn := utls.UClient(dialConn, &utls.Config{
		InsecureSkipVerify: true,
		KeyLogWriter:       c.tlsKeyLogWriter,
	}, utls.HelloGolang)
	defer func(conn *utls.UConn) {
		_ = conn.Close()
	}(conn)
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		return err
	}
	defer clearDeadline()
	if err := conn.HandshakeContext(ctx); err != nil {
		return err
	}

	// When establish an HTTPS connection to server and send a valid request with TWFID to it
	// The **TLS ServerHello SessionId** is the first part of token
	log.Printf("ECAgent request: /por/conf.csp & /por/rclist.csp")
	_, err = io.WriteString(
		conn,
		"GET /por/conf.csp HTTP/1.1\r\nHost: "+c.server+
			"\r\nCookie: "+c.cookieHeader()+
			"\r\n\r\nGET /por/rclist.csp HTTP/1.1\r\nHost: "+c.server+
			"\r\nCookie: "+c.cookieHeader()+"\r\n\r\n",
	)
	if err != nil {
		return err
	}

	sessionID := hex.EncodeToString(conn.HandshakeState.ServerHello.SessionId)
	log.Printf("Server session ID: %s", sessionID)

	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	if n == 0 || err != nil {
		return fmt.Errorf("ECAgent request invalid: read %d bytes: %w", n, err)
	}

	return c.setToken(sessionID)
}

func (c *Client) requestIP() error {
	// Release the previous IP/session control stream first; the gateway rejects
	// a second one for the same virtual IP while the old one is still open.
	c.requestIPConnMu.Lock()
	if c.requestIPConn != nil {
		_ = c.requestIPConn.Close()
		c.requestIPConn = nil
	}
	c.requestIPConnMu.Unlock()

	ctx, cancel := c.rawRequestContext()
	defer cancel()
	conn, err := c.tlsConn(ctx, "L3IP")
	if err != nil {
		return err
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = conn.Close()
		}
	}()
	clearDeadline, err := armConnectionContext(ctx, conn)
	if err != nil {
		return err
	}
	defer clearDeadline()

	token, err := c.snapshotToken()
	if err != nil {
		return err
	}

	// Request IP Packet
	message := []byte{0x00, 0x00, 0x00, 0x00}
	message = append(message, token[:]...)
	message = append(message, []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff}...)

	n, err := conn.Write(message)
	if err != nil {
		return err
	}

	log.DebugPrintf("Request IP: wrote %d bytes", n)
	log.DebugDumpHex(message[:n])

	reply := make([]byte, 0x80)
	n, err = conn.Read(reply)
	if err != nil {
		return err
	}

	log.DebugPrintf("Request IP: read %d bytes", n)
	log.DebugDumpHex(reply[:n])

	ip, err := decodeRequestIPReply(reply[:n])
	if err != nil {
		return err
	}

	c.sessionMu.Lock()
	previousIP := c.ip
	c.ip = ip
	c.ipReverse = []byte{ip[3], ip[2], ip[1], ip[0]}
	handler := c.ipUpdateHandler
	c.sessionMu.Unlock()
	if handler != nil && previousIP != nil && !previousIP.Equal(ip) {
		log.Printf("Client IP changed from %s to %s; updating local stack", previousIP, ip)
		if err := handler(ip); err != nil {
			log.Printf("Update local stack IP: %v", err)
		}
	}
	if c.underlayDialer != nil {
		c.underlayDialer.ExcludeIP(ip)
	}

	log.Printf("Client IP: %s", ip.String())

	// Request IP conn CAN NOT be closed, otherwise tx/rx handshake will fail
	c.setRequestIPConn(conn)
	succeeded = true

	return nil
}

// decodeRequestIPReply classifies the gateway's answer to SEND_IP (0x00).
// The macOS svpnservice HandCmdMsg table defines these codes; mapping them here
// gives the recovery loop the same semantics as the official RECONNECT flow
// (IPVALID / SHUTDOWN / IPKICK / RECONNECTLATER_*).
func decodeRequestIPReply(reply []byte) (net.IP, error) {
	if len(reply) == 0 {
		return nil, fmt.Errorf("request IP reply is empty: %w", errVPNHandshakeClosed)
	}
	switch reply[0] {
	case 0x00: // SEND_IP accepted (official equivalent: IPVALID)
	case 0x05: // IP_IS_BUSY
		return nil, fmt.Errorf("request IP reply: IP_IS_BUSY (0x05): %w: %w", ErrSangforReconnectLater, errSangforSessionConflict)
	case 0x06: // MEMORY_POOL
		return nil, fmt.Errorf("request IP reply: MEMORY_POOL (0x06): %w", ErrSangforReconnectLater)
	case 0x07: // SYSTEM_IS_BUSY
		return nil, fmt.Errorf("request IP reply: SYSTEM_IS_BUSY (0x07): %w", ErrSangforReconnectLater)
	case 0x08: // SHUTDOWN
		return nil, fmt.Errorf("request IP reply: %w", ErrSangforShutdown)
	case 0x09: // CONFLICT
		return nil, fmt.Errorf("request IP reply: CONFLICT (0x09): %w: %w", ErrSangforReconnectLater, errSangforSessionConflict)
	default:
		return nil, fmt.Errorf("unexpected request IP reply: 0x%02x", reply[0])
	}
	if len(reply) < 8 {
		return nil, fmt.Errorf("request IP reply too short: %d bytes", len(reply))
	}
	return append(net.IP(nil), reply[4:8]...), nil
}

func (c *Client) setRequestIPConn(conn net.Conn) {
	c.requestIPConnMu.Lock()
	if c.requestIPConn != nil {
		_ = c.requestIPConn.Close()
	}
	c.requestIPConn = conn
	c.requestIPConnMu.Unlock()

	c.requestIPKeepAlive.Do(func() {
		go c.requestIPKeepAliveLoop()
	})
}

func (c *Client) requestIPKeepAliveLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.lifecycleCtx.Done():
			return
		case <-ticker.C:
			c.requestIPConnMu.Lock()
			conn := c.requestIPConn
			c.requestIPConnMu.Unlock()
			runtime.KeepAlive(conn)
		}
	}
}
