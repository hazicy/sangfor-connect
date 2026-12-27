package easyconnect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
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
	"strconv"
	"strings"
	"time"

	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/internal/log"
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
	c.lastSessionCheck.Store(time.Now().Unix())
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
