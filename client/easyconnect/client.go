package easyconnect

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/internal/hardid"
	"github.com/hazicy/sangfor-connect/internal/hook"
	"github.com/hazicy/sangfor-connect/internal/log"
	"go4.org/netipx"
)

const (
	easyConnectHTTPTimeout           = 30 * time.Second
	easyConnectDialTimeout           = 10 * time.Second
	easyConnectResponseHeaderTimeout = 15 * time.Second
	easyConnectRawRequestTimeout     = 15 * time.Second
)

type AuthOptions struct {
	Username      string
	Password      string
	TOTPSecret    string
	Certificate   tls.Certificate
	GraphCodeFile string
}

type ResourceOptions struct {
	Fetch          bool
	IncludeDomains bool
}

type Options struct {
	Context         context.Context
	Server          string
	Auth            AuthOptions
	SessionID       string
	TestMultiLine   bool
	EnableHardID    bool
	Resources       ResourceOptions
	UnderlayDialer  client.UnderlayDialer
	TLSKeyLogWriter io.Writer
	// HardIDCachePath enables caching of the computed hardware fingerprint,
	// matching the official client which persists the value so that a
	// transient failure does not register a new terminal. Optional.
	HardIDCachePath  string
	ChallengeHandler authchallenge.Handler
	// TunnelState enables automatic L3 recovery and reports aggregate tunnel health.
	TunnelState func(string)
}

type Client struct {
	server            string // Example: vpn.example.com:443. No protocol prefix
	username          string
	password          string
	totpSecret        string
	tlsCert           tls.Certificate
	testMultiLine     bool
	parseResource     bool
	useDomainResource bool
	tcpTunnelOnly     bool

	httpClient        *http.Client
	underlayDialer    client.UnderlayDialer
	tlsKeyLogWriter   io.Writer
	rawRequestTimeout time.Duration

	sessionMu    sync.RWMutex // guards twfID, token, tokenSession, ip and ipReverse
	twfID        string
	token        *[48]byte
	tokenSession string // 31 hex chars of the TLS ServerHello session used by token

	// easyConnectHardID mirrors the Sangfor "HID" fingerprint. When enabled it is
	// computed once and attached to every portal request as the SSL_REMOTE_MAC /
	// SSL_REMOTE_HOST cookies, matching what the official client does.
	hardIDEnabled bool
	hardID        string
	hardIDMAC     string
	hardIDHost    string
	hardIDCache   string
	collectHardID func(string) (hardid.Info, error)

	lineList []string

	ipResources     []client.IPResource
	domainResources client.DomainResources
	ipSet           *netipx.IPSet
	dnsResource     map[string][]net.IP
	dnsServer       string
	dnsServers      []string
	dnsFilter       []string

	ip              net.IP // Client IP
	ipReverse       []byte
	ipUpdateHandler func(net.IP) error

	lifecycleCtx       context.Context
	lifecycleCancel    context.CancelFunc
	requestIPConn      net.Conn
	requestIPMu        sync.Mutex // serializes control stream replacement and IP publication
	requestIPConnMu    sync.Mutex
	requestIPKeepAlive sync.Once
	keepAliveStarted   sync.Once
	closeOnce          sync.Once
	l3Conns            map[*L3Conn]struct{}
	l3ConnsMu          sync.Mutex
	resumeMu           sync.Mutex
	lastResume         time.Time
	graphCodeFile      string
	challengeHandler   authchallenge.Handler
	status             atomic.Value
	reconnects         atomic.Uint64
	lastSessionCheck   atomic.Int64
	tunnelState        func(string)
}

func NewClient(options Options) *Client {
	ctx := options.Context
	if ctx == nil {
		ctx = context.Background()
	}
	lifecycleCtx, lifecycleCancel := context.WithCancel(ctx)
	challengeHandler := options.ChallengeHandler
	if challengeHandler == nil {
		challengeHandler = authchallenge.NewCLIHandler(authchallenge.CLIOptions{})
	}
	c := &Client{
		server:            options.Server,
		username:          options.Auth.Username,
		password:          options.Auth.Password,
		totpSecret:        options.Auth.TOTPSecret,
		tlsCert:           options.Auth.Certificate,
		testMultiLine:     options.TestMultiLine,
		parseResource:     options.Resources.Fetch,
		useDomainResource: options.Resources.IncludeDomains,
		httpClient:        &http.Client{Timeout: easyConnectHTTPTimeout},
		underlayDialer:    options.UnderlayDialer,
		tlsKeyLogWriter:   options.TLSKeyLogWriter,
		rawRequestTimeout: easyConnectRawRequestTimeout,
		twfID:             options.SessionID,
		hardIDEnabled:     options.EnableHardID,
		hardIDCache:       options.HardIDCachePath,
		collectHardID:     hardid.CollectCached,
		lifecycleCtx:      lifecycleCtx,
		lifecycleCancel:   lifecycleCancel,
		graphCodeFile:     options.Auth.GraphCodeFile,
		challengeHandler:  challengeHandler,

		l3Conns: make(map[*L3Conn]struct{}),
	}
	if options.TunnelState != nil {
		report := options.TunnelState
		c.tunnelState = func(state string) {
			previous, _ := c.status.Swap(state).(string)
			if previous == "reconnecting" && state == "connected" {
				c.reconnects.Add(1)
			}
			report(state)
		}
	}
	c.setHTTPTransport(&tls.Config{InsecureSkipVerify: true})
	return c
}

// Close releases background resources held by the client. Safe to call
// multiple times.
func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.lifecycleCancel()
		c.httpClient.CloseIdleConnections()
		c.requestIPConnMu.Lock()
		if c.requestIPConn != nil {
			_ = c.requestIPConn.Close()
			c.requestIPConn = nil
		}
		c.requestIPConnMu.Unlock()
	})
}

func (c *Client) IP() (net.IP, error) {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	if c.ip == nil {
		return nil, errors.New("IP not available")
	}

	return c.ip.To4(), nil
}

func (c *Client) IPSet() (*netipx.IPSet, error) {
	if c.ipSet == nil {
		return nil, errors.New("IP set not available")
	}

	return c.ipSet, nil
}

func (c *Client) IPResources() ([]client.IPResource, error) {
	if c.ipResources == nil {
		return nil, errors.New("IP resources not available")
	}

	return c.ipResources, nil
}

func (c *Client) DomainResources() (client.DomainResources, error) {
	if c.domainResources == nil {
		return nil, errors.New("domain resources not available")
	}

	return c.domainResources, nil
}

func (c *Client) DNSResource() (map[string][]net.IP, error) {
	if c.dnsResource == nil {
		return nil, errors.New("DNS resource not available")
	}

	return c.dnsResource, nil
}

func (c *Client) DNSServer() (string, error) {
	if c.dnsServer == "" {
		return "", errors.New("DNS server not available")
	}

	return c.dnsServer, nil
}

func (c *Client) DNSServers() ([]string, error) {
	if len(c.dnsServers) == 0 {
		return nil, errors.New("DNS servers not available")
	}
	return append([]string(nil), c.dnsServers...), nil
}

func (c *Client) CanUseTCPTunnel() bool {
	return c.tcpTunnelOnly
}

// SessionID returns the authenticated session after Setup succeeds. Treat it as a credential.
func (c *Client) SessionID() string {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.twfID
}

// UsesHardwareID reports whether the authenticated session uses device fingerprint cookies.
func (c *Client) UsesHardwareID() bool { return c.hardIDMAC != "" || c.hardIDHost != "" }

// Authenticate signs in without opening a tunnel or starting session keepalive.
func (c *Client) Authenticate() error {
	return c.ensureSession()
}

// Logout asks the gateway to end the authenticated session before Close.
//
// It mirrors the official client (ECAgent / CSClient):
//
//	POST /por/logout.csp?twfid=<twfid>&language=<lang>
//
// with the TWFID cookie attached. A redirect (302 to the login page) means the
// session is already gone, which the official client also treats as success.
func (c *Client) Logout(ctx context.Context) error {
	if c.twfID == "" {
		return nil
	}

	u := url.URL{
		Scheme: "https",
		Host:   c.server,
		Path:   "/por/logout.csp",
	}
	q := url.Values{}
	q.Set("twfid", c.SessionID())
	q.Set("language", "en_US")
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
	if err != nil {
		return err
	}
	c.setCookieHeader(req)
	httpClient := *c.httpClient
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// 2xx is success; 3xx means the gateway already dropped the session and is
	// bouncing us to the login portal. Anything else is a real failure.
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("gateway returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) Setup() error {
	if c.underlayDialer == nil {
		return errors.New("underlay dialer is required")
	}
	if err := c.ensureSession(); err != nil {
		return err
	}

	// Probe at most once. If the selected line changes, establish one fresh
	// session on that line before continuing setup.
	if c.testMultiLine {
		configStr, err := c.requestConfig()
		if err != nil {
			log.Warnf("Error occurred while requesting config: %v", err)
		} else if err := c.parseLineListFromConfig(configStr); err != nil {
			log.Warnf("Error occurred while parsing config: %v", err)
		} else {
			log.Printf("Line list: %v", c.lineList)

			bestLine, err := findBestLine(c.lineList, c.dialContext, c.tlsKeyLogWriter)
			if err != nil {
				log.Warnf("Error occurred while finding best line: %v", err)
			} else {
				log.Printf("Best line: %v", bestLine)
				if c.server != bestLine {
					// Re-login on the new line creates a second session; release
					// the one already established on the old line first, the way
					// the official client does when it switches gateways.
					logoutCtx, cancel := context.WithTimeout(c.lifecycleCtx, 5*time.Second)
					if err := c.Logout(logoutCtx); err != nil {
						log.Warnf("Logout before switching line failed: %v", err)
					}
					cancel()

					c.server = bestLine
					c.testMultiLine = false
					c.twfID = ""
					if err := c.ensureSession(); err != nil {
						return err
					}
				}
			}
		}
	}

	// Then, use the TwfID to get token
	err := c.requestToken()
	if err != nil {
		return err
	}

	startTime := time.Now()

	// Then we get the resources from server
	if c.parseResource {
		resources, err := c.requestResources()
		if err != nil {
			log.Warnf("Error occurred while requesting resources: %v", err)
		} else {
			// Parse the resources
			err = c.parseResources(resources)
			if err != nil {
				log.Warnf("Error occurred while parsing resources: %v", err)
			}
		}
	}

	if c.tcpTunnelOnly {
		log.Println("Server disabled virtual IP allocation; using TCP tunnel")
	} else {
		// Error may occur if we request too fast
		if time.Since(startTime) < time.Second {
			time.Sleep(time.Second - time.Since(startTime))
		}

		// Finally, use the token to get client IP
		if err := c.requestIP(); err != nil {
			return err
		}
	}

	// Periodic session keepalive. Without this, sangfor servers with strict
	// idle policies (observed at HUST) close the session as idle, which
	// surfaces as "broken pipe" + "unexpected handshake reply" panics in
	// the L3 tunnel layer. The official EasyConnect client calls
	// /por/update_session.csp; we mirror that. Guarded by sync.Once so the
	// repeated Setup calls don't double-start it.
	c.keepAliveStarted.Do(func() {
		hook.RegisterTerminalFunc("CloseSessionKeepAlive", func(ctx context.Context) error {
			c.Close()
			return nil
		})
		go c.sessionKeepAliveLoop()
	})

	return nil
}

func (c *Client) ensureSession() error {
	// The official client resolves the hardware fingerprint before login and
	// attaches SSL_REMOTE_MAC / SSL_REMOTE_HOST to every portal request.
	if c.hardIDEnabled {
		c.resolveHardID()
	}
	if c.twfID != "" {
		return nil
	}
	return c.requestTwfID(c.graphCodeFile)
}

// resolveHardID computes the Sangfor hardware fingerprint once, mimicking the
// ECAgent getHid implementation. Failures are non fatal: login simply proceeds
// without the device fingerprint.
func (c *Client) resolveHardID() {
	if c.hardIDMAC != "" || c.hardIDHost != "" {
		return
	}

	info, err := c.collectHardID(c.hardIDCache)
	if err != nil {
		log.Printf("HardID: %v", err)
		return
	}

	c.hardID = info.HID
	c.hardIDMAC = info.MAC
	c.hardIDHost = info.HostName

	log.Printf("HardID: hid=%s mac=%s hostname=%s", info.HID, info.MAC, info.HostName)
}

func (c *Client) setHTTPTransport(tlsConfig *tls.Config) {
	if transport, ok := c.httpClient.Transport.(*http.Transport); ok {
		transport.CloseIdleConnections()
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The official client talks to the gateway directly. The portal requests
	// must never be sent through a system/HTTP proxy (http_proxy & friends):
	// after sleep/wake that proxy is frequently unreachable, which silently
	// kills the session keepalive and leaves the tunnel stuck reconnecting.
	transport.Proxy = nil
	transport.DialContext = c.dialContext
	transport.TLSClientConfig = tlsConfig.Clone()
	if c.tlsKeyLogWriter != nil {
		transport.TLSClientConfig.KeyLogWriter = c.tlsKeyLogWriter
	}
	transport.ResponseHeaderTimeout = easyConnectResponseHeaderTimeout
	c.httpClient.Transport = transport
}

func (c *Client) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if c.underlayDialer == nil {
		return (&net.Dialer{Timeout: easyConnectDialTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, network, address)
	}
	return c.underlayDialer.DialContext(ctx, network, address)
}

func (c *Client) rawRequestContext() (context.Context, context.CancelFunc) {
	return c.rawRequestContextFrom(c.lifecycleCtx)
}

func (c *Client) rawRequestContextFrom(parent context.Context) (context.Context, context.CancelFunc) {
	timeout := c.rawRequestTimeout
	if timeout <= 0 {
		timeout = easyConnectRawRequestTimeout
	}
	return context.WithTimeout(parent, timeout)
}

func armConnectionContext(ctx context.Context, conn net.Conn) (func(), error) {
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	return func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}, nil
}

const (
	sessionKeepAliveInterval = 60 * time.Second
	// Both packet streams can report the same disconnection; coalesce them so
	// one socket error triggers at most one session refresh.
	sessionReconnectDebounce = 10 * time.Second
	// Two consecutive update_session failures are treated as a dead session.
	// The official shell polls the same endpoint and reacts the same way.
	sessionKeepAliveFailureLimit = 2
)

func (c *Client) sessionKeepAliveLoop() {
	ticker := time.NewTicker(sessionKeepAliveInterval)
	defer ticker.Stop()
	c.runSessionKeepAlive(ticker.C, 10*time.Second)
}

func (c *Client) runSessionKeepAlive(ticks <-chan time.Time, requestTimeout time.Duration) {
	failures := 0
	for {
		select {
		case <-c.lifecycleCtx.Done():
			return
		case <-ticks:
			ctx, cancel := context.WithTimeout(c.lifecycleCtx, requestTimeout)
			err := c.requestUpdateSession(ctx)
			cancel()
			if err == nil {
				failures = 0
				continue
			}
			if err == errNotFound {
				log.Println("server does not support update_session, stopping keepalive")
				return
			}
			failures++
			log.Warnf("update_session keepalive failed (%d in a row): %v", failures, err)
			// The official client's shell polls the same endpoint and switches
			// to "reconnecting" when it fails. Two consecutive failures (two
			// minutes) means the session, not just the network, is likely gone;
			// start the same recovery a socket error would.
			if failures >= sessionKeepAliveFailureLimit {
				failures = 0
				go c.handleNetworkChange()
			}
		}
	}
}

// handleNetworkChange runs when the packet streams report a socket failure,
// matching how the official client reacts (socket errors and TCP keepalive are
// its only wake/network-change signals; it has no power notifications). The
// portal session is refreshed, the underlay interface is re-detected, and the
// IP-control stream is re-established with SEND_IP.
func (c *Client) handleNetworkChange() {
	// Both streams usually fail together; coalesce the recovery.
	c.resumeMu.Lock()
	defer c.resumeMu.Unlock()
	if !c.lastResume.IsZero() && time.Since(c.lastResume) < sessionReconnectDebounce {
		return
	}
	c.lastResume = time.Now()
	log.Print("Tunnel recovery started: refreshing session and re-establishing streams")

	c.httpClient.CloseIdleConnections()
	if refresher, ok := c.underlayDialer.(interface{ Refresh() string }); ok {
		if name := refresher.Refresh(); name != "" {
			log.Printf("Underlay interface after tunnel loss: %s", name)
		}
	}

	// Refresh the session before touching the tunnels: the gateway may have
	// rotated the TwfID, and a stale token makes replacement streams fail.
	updateCtx, updateCancel := context.WithTimeout(c.lifecycleCtx, 10*time.Second)
	if err := c.requestUpdateSession(updateCtx); err != nil && c.lifecycleCtx.Err() == nil {
		log.Warnf("Session refresh after tunnel loss failed: %v", err)
	}
	updateCancel()

	c.l3ConnsMu.Lock()
	conns := make([]*L3Conn, 0, len(c.l3Conns))
	for conn := range c.l3Conns {
		conns = append(conns, conn)
	}
	c.l3ConnsMu.Unlock()
	for _, conn := range conns {
		conn.resetStreams()
	}

	// The stream that requested the virtual IP is also the session's control
	// channel; a dead one is why replacement streams are closed immediately.
	// Re-issuing SEND_IP is our equivalent of the official RECONNECT: a success
	// is the same positive confirmation as IPVALID, and the failure codes carry
	// the same meaning as SHUTDOWN / IPKICK / RECONNECTLATER_*.
	if _, err := c.IP(); err != nil {
		return // TCP tunnel mode has no L3 session to probe
	}
	go c.probeSessionAfterTunnelLoss()
}

func (c *Client) probeSessionAfterTunnelLoss() {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		err := c.requestIP()
		if err == nil {
			return
		}
		if c.lifecycleCtx.Err() != nil {
			return
		}
		lastErr = err
		log.Warnf("Session probe after tunnel loss failed: %v", err)
		if c.classifySessionFailure(err) {
			return
		}
		select {
		case <-c.lifecycleCtx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
	// A stream that keeps closing without a reply means the gateway no longer
	// knows this session; do not let the data streams spin forever.
	if lastErr != nil && (errors.Is(lastErr, io.EOF) || errors.Is(lastErr, io.ErrUnexpectedEOF)) {
		log.Print("Gateway closed the replacement session without a reply; fresh login required")
		c.markTunnelState("relogin-required")
	}
}

// classifySessionFailure maps a probe error onto the official HandCmdMsg
// outcomes. It reports whether the session is known to be unusable, in which
// case the tunnel state has already been escalated.
func (c *Client) classifySessionFailure(err error) bool {
	switch {
	case errors.Is(err, ErrSangforShutdown):
		log.Print("Gateway ended the session (SHUTDOWN); stop the proxy and log in again")
		c.markTunnelState("gateway-ended-session")
		return true
	case errors.Is(err, errSangforSessionConflict):
		log.Print("Gateway rejected the session (IP_IS_BUSY/CONFLICT); fresh login required")
		c.markTunnelState("relogin-required")
		return true
	default:
		// RECONNECTLATER_* (busy) and network errors: keep retrying.
		return false
	}
}

// markTunnelState forces every active tunnel into state. Used when the session
// probe (not a packet stream) proves that reconnecting cannot succeed.
func (c *Client) markTunnelState(state string) {
	c.l3ConnsMu.Lock()
	conns := make([]*L3Conn, 0, len(c.l3Conns))
	for conn := range c.l3Conns {
		conns = append(conns, conn)
	}
	c.l3ConnsMu.Unlock()
	for _, conn := range conns {
		conn.markState(state)
	}
}

func (c *Client) registerL3Conn(conn *L3Conn) {
	c.l3ConnsMu.Lock()
	c.l3Conns[conn] = struct{}{}
	c.l3ConnsMu.Unlock()
}

func (c *Client) unregisterL3Conn(conn *L3Conn) {
	c.l3ConnsMu.Lock()
	delete(c.l3Conns, conn)
	c.l3ConnsMu.Unlock()
}

func (c *Client) snapshotToken() (*[48]byte, error) {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	if c.token == nil {
		return nil, errors.New("token is nil")
	}
	token := *c.token
	return &token, nil
}

// SetIPUpdateHandler registers a callback invoked when a resumed session
// receives a different virtual IP. The local TUN/gVisor stack must follow the
// new address or packets are dropped by the gateway.
func (c *Client) SetIPUpdateHandler(handler func(net.IP) error) {
	c.sessionMu.Lock()
	c.ipUpdateHandler = handler
	c.sessionMu.Unlock()
}

func (c *Client) snapshotIPReverse() []byte {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return append([]byte(nil), c.ipReverse...)
}

// setToken records the TLS session id that prefixes the packet-stream token.
func (c *Client) setToken(sessionID string) error {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if len(sessionID) < 31 {
		return errors.New("gateway TLS handshake did not return a usable session ID")
	}
	if len(c.twfID) < 16 {
		return errors.New("invalid EasyConnect session ID")
	}
	c.tokenSession = sessionID[:31]
	c.token = (*[48]byte)([]byte(c.tokenSession + "\x00" + c.twfID))
	return nil
}

// adoptTwfID applies a rotated session id returned by update_session.csp and
// rebuilds the packet-stream token, matching how the official client tracks
// the TWFID across the lifetime of a session. Without this, the gateway keeps
// returning EOF on replacement streams after the id changes.
func (c *Client) adoptTwfID(twfID string) {
	if twfID == "" {
		return
	}
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if twfID == c.twfID {
		return
	}
	c.twfID = twfID
	if len(c.tokenSession) == 31 && len(twfID) >= 16 {
		c.token = (*[48]byte)([]byte(c.tokenSession + "\x00" + twfID))
	}
	log.Printf("update_session rotated the session id")
}

func (c *Client) TunnelStatus() string { state, _ := c.status.Load().(string); return state }

func (c *Client) TunnelSummary() (string, uint64, string) {
	return c.TunnelStatus(), c.reconnects.Load(), ""
}
func (c *Client) LastSessionCheck() int64 { return c.lastSessionCheck.Load() }
