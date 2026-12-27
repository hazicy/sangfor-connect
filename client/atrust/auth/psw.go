package auth

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"

	"github.com/hazicy/sangfor-connect/internal/log"
)

type PasswordLogin struct {
	Username      string
	Password      string
	Domain        string
	GraphCodeFile string
}

func (m PasswordLogin) AuthType() string {
	return "auth/psw"
}

func (m PasswordLogin) LoginDomain() string {
	return m.Domain
}

func (m PasswordLogin) login(s *Session, _ AuthInfo) error {
	// Session.Login reaches this method only after the gateway rejects cached login.
	if m.Password == "" {
		prompt, ok := s.challengeHandler.(interface{ PromptPassword() (string, error) })
		if !ok {
			return fmt.Errorf("VPN password required: set SCONNECT_PASSWORD or run sconnect start in a terminal")
		}
		password, err := prompt.PromptPassword()
		if err != nil {
			return err
		}
		if password == "" {
			return fmt.Errorf("empty VPN password")
		}
		m.Password = password
	}
	return s.loginAuthPsw(m.Username, m.Password, m.Domain, m.GraphCodeFile)
}

func (s *Session) loginAuthPsw(username, password, loginDomain, graphCodeFile string) error {
	process := func(graphCheckCode string) (int, error) {
		return s.pswImpl(username, password, loginDomain, graphCheckCode)
	}
	return s.withGraphCheckCode(process, graphCodeFile)
}

func (s *Session) pswImpl(username, password, loginDomain, graphCheckCode string) (int, error) {
	log.Debug("Perform POST /passport/v1/auth/psw")

	N, ok := new(big.Int).SetString(s.pubKey, 16)
	if !ok {
		return 0, fmt.Errorf("invalid RSA public key modulus")
	}
	E, err := strconv.Atoi(s.pubKeyExp)
	if err != nil || E <= 0 {
		return 0, fmt.Errorf("invalid RSA public key exponent %q", s.pubKeyExp)
	}
	pub := &rsa.PublicKey{N: N, E: E}

	msg := []byte(password + "_" + s.antiReplayRand)
	cipherBytes, err := encryptPKCS1v15Chunks(pub, msg)
	if err != nil {
		return 0, err
	}
	encryptedPwd := hex.EncodeToString(cipherBytes)

	s.username = username + "@" + loginDomain
	data := map[string]interface{}{
		"username":    s.username,
		"password":    encryptedPwd,
		"rememberPwd": "0",
	}

	if graphCheckCode != "" {
		data["graphCheckCode"] = graphCheckCode
	}
	postBody, _ := json.Marshal(data)

	u := s.baseURL + "/passport/v1/auth/psw"
	req, _ := http.NewRequest("POST", u+"?"+WithSharedParams(nil).Encode(), bytes.NewReader(postBody))
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Content-Type", "application/json;charset=utf-8")
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-env", s.env)
	req.Header.Set("x-sdp-traceid", s.randSdpId())

	resp, err := s.request(req)
	if err != nil {
		return 0, err
	}
	defer func(Body io.ReadCloser) {
		_ = Body.Close()
	}(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("password authentication HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, err
	}

	var re struct {
		Code    *int   `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Ticket               string `json:"ticket"`
			GraphCheckCodeEnable int    `json:"graphCheckCodeEnable"`
			NextService          string `json:"nextService"`
			AntiReplayRand       string `json:"antiReplayRand"`
		} `json:"data"`
	}
	err = json.Unmarshal(body, &re)
	if err != nil {
		return 0, err
	}
	if re.Code == nil {
		return 0, fmt.Errorf("password authentication response missing code")
	}
	if *re.Code != 0 {
		if re.Data.GraphCheckCodeEnable == 1 {
			return re.Data.GraphCheckCodeEnable, nil
		}
		return 0, fmt.Errorf("password authentication failed with code %d: %s", *re.Code, re.Message)
	}

	if re.Data.Ticket == "" && re.Data.GraphCheckCodeEnable == 0 {
		return 0, fmt.Errorf("password authentication succeeded without a ticket")
	}
	s.ticket = re.Data.Ticket

	s.nextService = re.Data.NextService
	// The server issues a fresh antiReplayRand; the challenge token must use it (stale -> 75500000).
	if re.Data.AntiReplayRand != "" {
		s.antiReplayRand = re.Data.AntiReplayRand
	}

	return re.Data.GraphCheckCodeEnable, nil
}

func encryptPKCS1v15Chunks(pub *rsa.PublicKey, plaintext []byte) ([]byte, error) {
	maxChunkSize := pub.Size() - 11
	if maxChunkSize <= 0 {
		return nil, fmt.Errorf("RSA public key is too small")
	}

	ciphertext := make([]byte, 0, ((len(plaintext)+maxChunkSize-1)/maxChunkSize)*pub.Size())
	for len(plaintext) > 0 {
		chunkSize := min(len(plaintext), maxChunkSize)
		chunk, err := rsa.EncryptPKCS1v15(rand.Reader, pub, plaintext[:chunkSize])
		if err != nil {
			return nil, err
		}
		ciphertext = append(ciphertext, chunk...)
		plaintext = plaintext[chunkSize:]
	}
	return ciphertext, nil
}

// encryptChallengeResponse encrypts a code as "<code>_<antiReplayRand>" via PKCS#1 v1.5, like the password.
func (s *Session) encryptChallengeResponse(code string) (string, error) {
	N, ok := new(big.Int).SetString(s.pubKey, 16)
	if !ok {
		return "", fmt.Errorf("invalid RSA public key modulus")
	}
	E, err := strconv.Atoi(s.pubKeyExp)
	if err != nil || E <= 0 {
		return "", fmt.Errorf("invalid RSA public key exponent %q", s.pubKeyExp)
	}
	pub := &rsa.PublicKey{N: N, E: E}
	cipherBytes, err := encryptPKCS1v15Chunks(pub, []byte(code+"_"+s.antiReplayRand))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(cipherBytes), nil
}
