package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lucientong/wormhole/pkg/p2p"
	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/lucientong/wormhole/pkg/tunnel"
	"github.com/lucientong/wormhole/pkg/version"
	"github.com/rs/zerolog/log"
)

const (
	defaultControlRPCTimeout = 15 * time.Second
	maxControlResponseSize   = 64 * 1024
	minReconnectInterval     = 100 * time.Millisecond
	reconnectFlapGuard       = 30 * time.Second
	localHealthProbeTimeout  = 300 * time.Millisecond
)

// RelayClient owns the control-plane connection to the wormhole server:
// dialing (with optional TLS), authentication, tunnel registration
// (single- and multi-tunnel), heartbeating, accepting inbound streams and
// dispatching them to the local service, and the reconnect loop that ties
// it all together for the lifetime of the client process.
type RelayClient interface {
	// Run dials the server and blocks, transparently reconnecting on
	// connection loss, until ctx is done, Close is called, or
	// MaxReconnectAttempts is exhausted.
	Run(ctx context.Context) error
	// Close tears down the current connection (mux + underlying conn).
	Close()

	IsConnected() bool
	// Mux returns the current relay multiplexer, or nil if not connected.
	Mux() *tunnel.Mux
	TunnelID() string
	PublicURL() string
	SessionID() string
	ServerSupports(capability string) bool
	// ResolveLocalAddr returns the local host/port a StreamRequest tagged
	// with tunnelID should be forwarded to (multi-tunnel aware).
	ResolveLocalAddr(tunnelID string) (host string, port int)

	ListActiveTunnels() []ActiveTunnel
	ReloadTunnels(ctx context.Context, newDefs []TunnelDef)
	CreateTunnel(ctx context.Context, def TunnelDef) (*ActiveTunnel, error)
	DeleteTunnel(ctx context.Context, name string) error
	CloseTunnel(ctx context.Context, tunnelID, reason string) error
	// CloseAllTunnels gracefully closes every active tunnel (single- and
	// multi-tunnel mode), best-effort, ahead of a full shutdown.
	CloseAllTunnels(ctx context.Context, reason string)
	RequestStats(ctx context.Context) (*proto.StatsResponse, error)
}

// relayClient is the concrete RelayClient implementation.
type relayClient struct {
	config Config

	forwarder localForwarder
	stats     statsRecorder
	// p2pStatus is read-only, used only to enrich the post-registration
	// status banner with NAT/traversability info — RelayClient otherwise
	// has no dependency on the P2P subsystem.
	p2pStatus *p2p.Manager

	// closeCh is Client's shared shutdown signal (shared, not owned).
	closeCh <-chan struct{}
	// wg is Client's shared goroutine-tracking WaitGroup (shared, not owned).
	wg *sync.WaitGroup

	// afterConnect, if set, is invoked (wg-tracked) once per successful
	// connect+register cycle, right before blocking on the connection —
	// wired by Client to kick off an async P2P offer attempt without
	// RelayClient needing to know P2PSession exists.
	afterConnect func(ctx context.Context)
	// onNotification, if set, is invoked when the server pushes a
	// P2POfferResponse over an inbound stream (another client wants to
	// reach us) — wired by Client to P2PSession.HandleNotification.
	onNotification func(ctx context.Context, relay RelayChannel, resp *proto.P2POfferResponse, candidates []string)

	strictRoutes       bool       // retain exact route selection across reconnects after visitor use
	changeMu           sync.Mutex // serialize registration, reload and Control mutations
	mu                 sync.Mutex
	conn               net.Conn
	mux                *tunnel.Mux
	connected          uint32
	publicURL          string
	tunnelID           string
	tcpPort            uint32
	sessionID          string // Server-assigned session ID (for reconnect awareness).
	serverCapabilities []string

	// Multi-tunnel state (populated after registration). Single-tunnel
	// mode uses publicURL/tunnelID directly; multi-tunnel mode populates
	// these maps. activeTunnelsByID mirrors activeTunnels keyed by TunnelID
	// for O(1) ResolveLocalAddr lookups.
	activeTunnels     map[string]*ActiveTunnel // name → active tunnel
	activeTunnelsByID map[string]*ActiveTunnel // tunnelID → active tunnel
	activeTunnelsMu   sync.RWMutex
	singleTunnelMode  atomic.Bool

	// activeStreams counts inbound streams currently being serviced by
	// handleStream, bounded by config.MaxConcurrentStreams. Without
	// this, a compromised or misbehaving server could
	// open unbounded streams on the relay Mux and exhaust this client's
	// goroutines/memory.
	activeStreams int32
}

// newRelayClient creates a new relay client. forwarder hands off accepted
// StreamRequests to the local service; stats records traffic/connection
// counters; p2pStatus (optional) is read for the status banner only.
func newRelayClient(config Config, forwarder localForwarder, stats statsRecorder, p2pStatus *p2p.Manager, closeCh <-chan struct{}, wg *sync.WaitGroup) *relayClient {
	return &relayClient{
		config:            config,
		forwarder:         forwarder,
		stats:             stats,
		p2pStatus:         p2pStatus,
		closeCh:           closeCh,
		wg:                wg,
		activeTunnels:     make(map[string]*ActiveTunnel),
		activeTunnelsByID: make(map[string]*ActiveTunnel),
	}
}

// setAfterConnect wires the post-connect hook (internal composition-root
// wiring, not part of the RelayClient interface).
func (r *relayClient) setAfterConnect(fn func(ctx context.Context)) {
	r.afterConnect = fn
}

// setNotificationHandler wires the inbound-P2P-notification hook
// (internal composition-root wiring, not part of the RelayClient interface).
func (r *relayClient) setNotificationHandler(fn func(ctx context.Context, relay RelayChannel, resp *proto.P2POfferResponse, candidates []string)) {
	r.onNotification = fn
}

func (r *relayClient) reconnectSettings() (time.Duration, time.Duration, float64) {
	base := max(r.config.ReconnectInterval, minReconnectInterval)
	return base, max(r.config.MaxReconnectInterval, base), max(r.config.ReconnectBackoff, 1.0)
}

// Run connects to the server with automatic reconnection.
func (r *relayClient) Run(ctx context.Context) error {
	baseInterval, maxInterval, backoff := r.reconnectSettings()
	interval := baseInterval
	attempts := 0

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.closeCh:
			return nil
		default:
		}

		if err := r.connect(ctx); err != nil {
			if errors.Is(err, errVisitorRegistration) {
				return err
			}
			log.Error().Err(err).Msg("Connection failed")

			attempts++
			if r.config.MaxReconnectAttempts > 0 && attempts >= r.config.MaxReconnectAttempts {
				return fmt.Errorf("max reconnection attempts reached")
			}

			r.stats.addReconnect()

			// Exponential backoff with ±25% jitter using a stoppable timer.
			jitter := 0.75 + rand.Float64()*0.5 // #nosec G404 -- non-crypto backoff jitter
			wait := time.Duration(float64(interval) * jitter)
			if wait < minReconnectInterval {
				wait = minReconnectInterval
			}
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
				interval = time.Duration(float64(interval) * backoff)
				if interval > maxInterval {
					interval = maxInterval
				}
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-r.closeCh:
				timer.Stop()
				return nil
			}
			continue
		}

		if r.config.OnReady != nil {
			r.config.OnReady(tunnelInfos(r.ListActiveTunnels()))
		}
		connectedAt := time.Now()
		r.handleConnection(ctx)

		// Flap guard: only reset backoff and attempt counter if the session
		// stayed up longer than reconnectFlapGuard.
		if time.Since(connectedAt) > reconnectFlapGuard {
			attempts = 0
			interval = baseInterval
		}

		// Connection lost, will reconnect
		log.Warn().
			Str("tunnel_id", r.TunnelID()).
			Msg("Connection lost, reconnecting (tunnel will be re-registered)...")
	}
}

// connect establishes a connection to the server.
func (r *relayClient) connect(ctx context.Context) error {
	// Dial server (plain TCP or TLS).
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
	}

	var conn net.Conn
	var err error

	if r.config.TLSEnabled {
		tlsConfig, tlsErr := r.buildTLSConfig()
		if tlsErr != nil {
			return fmt.Errorf("build TLS config: %w", tlsErr)
		}
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    tlsConfig,
		}
		conn, err = tlsDialer.DialContext(ctx, protocolTCP, r.config.ServerAddr)
	} else {
		conn, err = dialer.DialContext(ctx, protocolTCP, r.config.ServerAddr)
	}
	if err != nil {
		return fmt.Errorf("dial server: %w", err)
	}

	// Create multiplexer
	mux, err := tunnel.Client(conn, r.config.MuxConfig)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("create mux: %w", err)
	}

	clearConn := func() {
		r.mu.Lock()
		if r.mux == mux {
			r.mux = nil
		}
		if r.conn == conn {
			r.conn = nil
		}
		r.mu.Unlock()
		_ = mux.Close()
		_ = conn.Close()
	}

	r.changeMu.Lock()
	defer r.changeMu.Unlock()
	// Install mux so auth/register RPCs can open streams, but keep
	// connected=0 until auth and registration both succeed.
	r.mu.Lock()
	r.conn = conn
	r.mux = mux
	r.serverCapabilities = nil
	token := r.config.Token
	hasMultiTunnels := len(r.config.Tunnels) > 0 || r.config.LocalPort == 0
	r.mu.Unlock()

	log.Info().Str("server", r.config.ServerAddr).Msg("Connected to server")

	// Authenticate if token is provided.
	if token != "" {
		if err := r.authenticateWithRefresh(ctx); err != nil {
			clearConn()
			return fmt.Errorf("authenticate: %w", err)
		}
	}

	// "Connect" mode (`wormhole connect <target>`) doesn't expose a tunnel
	// of its own — it only needs the control connection to exchange P2P
	// signaling with the server, so tunnel registration is skipped entirely.
	if r.config.ConnectTarget != "" {
		r.stats.setConnectionTime(time.Now())
		atomic.StoreUint32(&r.connected, 1)
		return nil
	}

	// Register tunnel(s).
	if hasMultiTunnels {
		if err := r.registerAllTunnels(ctx); err != nil {
			clearConn()
			return fmt.Errorf("register tunnels: %w", err)
		}
	} else {
		if err := r.registerTunnel(ctx); err != nil {
			clearConn()
			return fmt.Errorf("register tunnel: %w", err)
		}
	}

	r.stats.setConnectionTime(time.Now())
	atomic.StoreUint32(&r.connected, 1)
	return nil
}

// buildTLSConfig builds a *tls.Config from the client configuration.
func (r *relayClient) buildTLSConfig() (*tls.Config, error) {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	if r.config.TLSInsecure {
		tlsConfig.InsecureSkipVerify = true // #nosec G402 -- user explicitly opted in via --tls-insecure
	}

	// Load custom CA certificate if specified.
	if r.config.TLSCACert != "" {
		pool, err := readCAPool(r.config.TLSCACert)
		if err != nil {
			return nil, err
		}
		tlsConfig.RootCAs = pool
	}

	// Extract hostname from server address for SNI.
	host, _, err := net.SplitHostPort(r.config.ServerAddr)
	if err != nil {
		// If no port in address, use as-is.
		host = r.config.ServerAddr
	}
	tlsConfig.ServerName = host

	return tlsConfig, nil
}

func readCAPool(path string) (*x509.CertPool, error) {
	caCert, err := os.ReadFile(path) // #nosec G304 -- path from CLI flag, not untrusted input
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("failed to parse CA certificate from %s", path)
	}
	return pool, nil
}

// ServerSupports reports whether the server advertised the given
// capability in its AuthResponse. An empty/nil capabilities list (no
// AuthResponse.Capabilities received yet, or an older server that
// predates this field) is treated as "unknown" and returns true, so
// behavior against older servers is unaffected — this only actively
// gates behavior once a server has explicitly told us its feature set.
func (r *relayClient) ServerSupports(name string) bool {
	r.mu.Lock()
	caps := r.serverCapabilities
	r.mu.Unlock()

	if len(caps) == 0 {
		return true
	}
	for _, capability := range caps {
		if capability == name {
			return true
		}
	}
	return false
}

// Unlike existing optional features, reuse requires explicit support. An
// older server would pass the internal response header through to its users.
func (r *relayClient) supportsHTTPReuse() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.serverCapabilities, proto.HTTPStreamReuse)
}

// capabilities returns the set of optional protocol features this client
// build actually supports/wants, advertised to the server via
// AuthRequest.Capabilities. "multi-tunnel" is unconditional;
// "p2p" reflects whether P2P is enabled in this client's config.
func (r *relayClient) capabilities() []string {
	caps := []string{"multi-tunnel", proto.HTTPStreamReuse}
	if r.config.P2PEnabled {
		caps = append(caps, "p2p")
	}
	return caps
}

// authenticateWithRefresh calls authenticate() and, if the server rejects the
// current token and Config.OnAuthFailure is set (e.g. wired to an OAuth2
// refresh_token grant by the CLI layer), attempts to obtain a fresh token
// and retries authentication exactly once. This lets a long-lived client
// survive an OIDC access token expiring mid-session or across a reconnect
// without requiring the user to run `wormhole login` again.
func (r *relayClient) authenticateWithRefresh(ctx context.Context) error {
	err := r.authenticate(ctx)
	if err == nil || r.config.OnAuthFailure == nil {
		return err
	}

	newToken, ok := r.config.OnAuthFailure(ctx)
	if !ok || newToken == "" {
		return err
	}

	log.Info().Msg("Auth token refreshed after rejection, retrying authentication")
	r.mu.Lock()
	r.config.Token = newToken
	r.mu.Unlock()

	return r.authenticate(ctx)
}

// doControlRPC opens a control stream, writes req, and reads a single control
// message response up to maxControlResponseSize with a hard deadline.
func (r *relayClient) doControlRPC(ctx context.Context, timeout time.Duration, req *proto.ControlMessage) (*proto.ControlMessage, error) {
	r.mu.Lock()
	mux := r.mux
	r.mu.Unlock()

	if mux == nil || mux.IsClosed() {
		return nil, fmt.Errorf("not connected")
	}

	if timeout <= 0 {
		timeout = defaultControlRPCTimeout
	}

	rpcCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stream, err := mux.OpenStreamContext(rpcCtx)
	if err != nil {
		return nil, fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	if deadlineErr := stream.SetDeadline(time.Now().Add(timeout)); deadlineErr != nil {
		return nil, fmt.Errorf("set deadline: %w", deadlineErr)
	}

	data, err := req.Encode()
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}

	if _, writeErr := stream.WriteContext(rpcCtx, data); writeErr != nil {
		return nil, fmt.Errorf("write request: %w", writeErr)
	}

	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, readErr := stream.ReadContext(rpcCtx, tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) > maxControlResponseSize {
				return nil, fmt.Errorf("control response exceeded %d bytes", maxControlResponseSize)
			}
			// Decode eagerly so single-read raw responses return without
			// blocking for EOF, while multi-chunk responses keep reading.
			if msg, decErr := proto.DecodeControlMessage(buf); decErr == nil {
				return msg, nil
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) && len(buf) > 0 {
				return proto.DecodeControlMessage(buf)
			}
			return nil, fmt.Errorf("read response: %w", readErr)
		}
	}
}

// authenticate sends an AuthRequest to the server and validates the response.
func (r *relayClient) authenticate(ctx context.Context) error {
	r.mu.Lock()
	token := r.config.Token
	subdomain := r.config.Subdomain
	r.mu.Unlock()

	req := proto.NewAuthRequest(token, version.Short(), subdomain)
	req.AuthRequest.Capabilities = r.capabilities()

	msg, err := r.doControlRPC(ctx, 10*time.Second, req)
	if err != nil {
		return err
	}

	if msg.AuthResponse == nil {
		return fmt.Errorf("unexpected response type (expected auth response)")
	}

	resp := msg.AuthResponse
	if !resp.Success {
		return fmt.Errorf("server rejected authentication: %s", resp.Error)
	}

	r.mu.Lock()
	if resp.Subdomain != "" {
		r.config.Subdomain = resp.Subdomain
	}
	if resp.SessionID != "" {
		r.sessionID = resp.SessionID
	}
	r.serverCapabilities = resp.Capabilities
	r.mu.Unlock()

	log.Info().
		Str("session_id", resp.SessionID).
		Str("subdomain", resp.Subdomain).
		Strs("server_capabilities", resp.Capabilities).
		Msg("Authenticated with server")

	return nil
}

// extractSubdomainFromURL derives a subdomain label from a registered HTTP(S)
// public URL (e.g. "https://abc123.example.com" -> "abc123").
func extractSubdomainFromURL(publicURL string) string {
	u, err := url.Parse(publicURL)
	if err != nil {
		return ""
	}
	if u.Scheme != protocolHTTP && u.Scheme != protocolHTTPS {
		return ""
	}
	host := u.Hostname()
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) < 3 {
		return ""
	}
	return parts[0]
}

// localEndpointDisplay formats the local target URL with an accurate scheme.
func localEndpointDisplay(protocol proto.Protocol, host string, port int) string {
	if host == "" {
		host = defaultLocalHost
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	switch protocol {
	case proto.ProtocolTCP:
		return "tcp://" + addr
	case proto.ProtocolHTTPS:
		return "https://" + addr
	default:
		return "http://" + addr
	}
}

// probeLocalService performs a fast best-effort TCP dial check so users get a
// friendly warning if they haven't started their local service yet.
func probeLocalService(ctx context.Context, host string, port int) bool {
	if port <= 0 {
		return false
	}
	if host == "" {
		host = defaultLocalHost
	}
	conn, err := (&net.Dialer{Timeout: localHealthProbeTimeout}).DialContext(ctx, protocolTCP, net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// registerTunnel registers a tunnel with the server.
func (r *relayClient) registerTunnel(ctx context.Context) error {
	if r.config.LocalPort < 0 || r.config.LocalPort > 65535 {
		return fmt.Errorf("invalid local port: %d", r.config.LocalPort)
	}

	r.mu.Lock()
	subdomain := r.config.Subdomain
	r.mu.Unlock()

	p := parseProtocol(r.config.Protocol)
	req := proto.NewRegisterRequest(uint32(r.config.LocalPort), p, subdomain, r.config.Hostname, r.config.PathPrefix) // #nosec G115
	req.RegisterRequest.Capabilities = []string{proto.HTTPStreaming, proto.VerifiedHTTPS}

	msg, err := r.doControlRPC(ctx, defaultControlRPCTimeout, req)
	if err != nil {
		return err
	}

	if msg.RegisterResponse == nil {
		return fmt.Errorf("unexpected response type")
	}

	resp := msg.RegisterResponse
	if !resp.Success {
		return fmt.Errorf("registration failed: %s", resp.Error)
	}

	r.mu.Lock()
	r.tunnelID = resp.TunnelID
	r.publicURL = resp.PublicURL
	r.tcpPort = resp.TCPPort
	// Persist server-assigned random subdomain so reconnect preserves the URL.
	if r.config.Subdomain == "" && r.config.Hostname == "" && p != proto.ProtocolTCP {
		if assigned := extractSubdomainFromURL(resp.PublicURL); assigned != "" {
			r.config.Subdomain = assigned
		}
	}
	r.mu.Unlock()
	r.singleTunnelMode.Store(true)

	log.Info().
		Str("tunnel_id", resp.TunnelID).
		Str("public_url", resp.PublicURL).
		Msg("Tunnel registered")

	if r.config.OnReady == nil {
		r.printTunnelBanner(ctx, p, resp.PublicURL)
	}
	return nil
}

func (r *relayClient) printTunnelBanner(ctx context.Context, p proto.Protocol, publicURL string) {
	localDisplay := localEndpointDisplay(p, r.config.LocalHost, r.config.LocalPort)
	fmt.Printf("\n")
	fmt.Printf("  🕳️  Wormhole is ready!\n")
	fmt.Printf("\n")
	fmt.Printf("  Forwarding:   %s -> %s\n", publicURL, localDisplay)
	if !probeLocalService(ctx, r.config.LocalHost, r.config.LocalPort) {
		fmt.Printf("  Warning:      ⚠️  No service detected on %s yet\n", localDisplay)
	}
	fmt.Printf("  Version:      %s\n", version.Short())
	switch {
	case r.p2pStatus != nil && r.p2pStatus.NATInfo() != nil:
		info := r.p2pStatus.NATInfo()
		traversable := info.Type.IsTraversable()
		fmt.Printf("  NAT Type:     %s\n", info.Type)
		fmt.Printf("  Public Addr:  %s\n", info.PublicAddr)
		if traversable {
			fmt.Printf("  Traversable:  ✅ Yes (P2P direct connections possible)\n")
		} else {
			fmt.Printf("  Traversable:  ⚠️  Limited (P2P only with non-Symmetric peers)\n")
		}
		fmt.Printf("  P2P Mode:     %s\n", r.p2pStatus.Mode())
	case r.config.P2PEnabled:
		fmt.Printf("  P2P:          ⚠️  NAT discovery failed, using relay mode\n")
	default:
		fmt.Printf("  P2P:          Disabled\n")
	}
	fmt.Printf("\n")
	if r.config.P2PEnabled {
		fmt.Printf("  Tip: Run 'wormhole nat-check' for detailed NAT diagnostics\n")
		fmt.Printf("\n")
	}
	fmt.Printf("  Press Ctrl+C to stop\n")
	fmt.Printf("\n")
}

// registerAllTunnels registers all tunnels from Config.Tunnels.
// It is used in multi-tunnel (config file) mode.
func (r *relayClient) registerAllTunnels(ctx context.Context) error {
	r.mu.Lock()
	defs := make([]TunnelDef, len(r.config.Tunnels))
	copy(defs, r.config.Tunnels)
	r.mu.Unlock()

	r.singleTunnelMode.Store(false)
	r.activeTunnelsMu.Lock()
	r.activeTunnels = make(map[string]*ActiveTunnel, len(defs))
	r.activeTunnelsByID = make(map[string]*ActiveTunnel, len(defs))
	r.activeTunnelsMu.Unlock()

	for _, def := range defs {
		at, err := r.registerOneTunnel(ctx, def)
		if err != nil {
			if def.VisitorEnv != "" {
				return fmt.Errorf("%w: %w", errVisitorRegistration, err)
			}
			log.Error().Err(err).Str("tunnel", def.Name).Msg("Failed to register tunnel")
			continue // Best effort: skip failed tunnels.
		}
		r.activeTunnelsMu.Lock()
		r.activeTunnels[def.Name] = at
		if at.TunnelID != "" {
			r.activeTunnelsByID[at.TunnelID] = at
		}
		r.activeTunnelsMu.Unlock()
	}

	r.activeTunnelsMu.RLock()
	count := len(r.activeTunnels)
	r.activeTunnelsMu.RUnlock()

	if count == 0 && len(defs) > 0 {
		return fmt.Errorf("all tunnel registrations failed")
	}

	if r.config.OnReady == nil {
		r.printMultiTunnelBanner(ctx)
	}
	return nil
}

// registerOneTunnel registers a single tunnel definition and returns its state.
func (r *relayClient) registerOneTunnel(ctx context.Context, def TunnelDef) (*ActiveTunnel, error) {
	if def.LocalPort < 0 || def.LocalPort > 65535 {
		return nil, fmt.Errorf("invalid local port: %d", def.LocalPort)
	}

	p := parseProtocol(def.Protocol)
	req := proto.NewRegisterRequest(uint32(def.LocalPort), p, def.Subdomain, def.Hostname, def.PathPrefix) // #nosec G115
	req.RegisterRequest.Capabilities = []string{proto.HTTPStreaming, proto.VerifiedHTTPS}
	if def.VisitorEnv != "" {
		if err := r.protect(req, def); err != nil {
			return nil, err
		}
		r.strictRoutes = true
	} else if r.strictRoutes {
		req.RegisterRequest.Capabilities = append(req.RegisterRequest.Capabilities, proto.ExplicitRoutes)
	}
	msg, err := r.doControlRPC(ctx, defaultControlRPCTimeout, req)
	if err != nil {
		return nil, err
	}
	if msg.RegisterResponse == nil {
		return nil, fmt.Errorf("unexpected response type")
	}

	resp := msg.RegisterResponse
	if !resp.Success {
		return nil, fmt.Errorf("registration failed: %s", resp.Error)
	}

	log.Info().
		Str("name", def.Name).
		Str("tunnel_id", resp.TunnelID).
		Str("public_url", resp.PublicURL).
		Int("local_port", def.LocalPort).
		Msg("Tunnel registered")

	return &ActiveTunnel{
		Def:       def,
		TunnelID:  resp.TunnelID,
		PublicURL: resp.PublicURL,
		TCPPort:   resp.TCPPort,
	}, nil
}

// printMultiTunnelBanner prints a startup banner listing all active tunnels
// sorted alphabetically by name.
func (r *relayClient) printMultiTunnelBanner(ctx context.Context) {
	r.activeTunnelsMu.RLock()
	names := make([]string, 0, len(r.activeTunnels))
	snapshot := make(map[string]*ActiveTunnel, len(r.activeTunnels))
	for name, at := range r.activeTunnels {
		names = append(names, name)
		snapshot[name] = at
	}
	r.activeTunnelsMu.RUnlock()

	slices.Sort(names)

	fmt.Printf("\n")
	fmt.Printf("  🕳️  Wormhole is ready! (%d tunnel(s) active)\n", len(names))
	fmt.Printf("\n")
	for _, name := range names {
		at := snapshot[name]
		localDisplay := localEndpointDisplay(parseProtocol(at.Def.Protocol), at.Def.LocalHost, at.Def.LocalPort)
		warn := ""
		if !probeLocalService(ctx, at.Def.LocalHost, at.Def.LocalPort) {
			warn = "  ⚠️  not listening yet"
		}
		fmt.Printf("  %-12s %s  →  %s%s\n", name+":", at.PublicURL, localDisplay, warn)
	}
	fmt.Printf("\n  Press Ctrl+C to stop\n\n")
}

// ListActiveTunnels returns a copy of the currently active tunnels.
func (r *relayClient) ListActiveTunnels() []ActiveTunnel {
	r.activeTunnelsMu.RLock()
	out := make([]ActiveTunnel, 0, len(r.activeTunnels))
	for _, at := range r.activeTunnels {
		out = append(out, *at)
	}
	r.activeTunnelsMu.RUnlock()

	// In single-tunnel mode also expose the main tunnel.
	r.mu.Lock()
	tunnelID, publicURL, tcpPort := r.tunnelID, r.publicURL, r.tcpPort
	r.mu.Unlock()
	if len(out) == 0 && tunnelID != "" {
		out = append(out, ActiveTunnel{
			Def: TunnelDef{
				Name:      "default",
				LocalPort: r.config.LocalPort,
				LocalHost: r.config.LocalHost,
				Protocol:  r.config.Protocol,
			},
			TunnelID:  tunnelID,
			PublicURL: publicURL,
			TCPPort:   tcpPort,
		})
	}
	return out
}

// tunnelDefEqual compares two TunnelDef entries, treating empty LocalHost and
// empty Protocol as equivalent to their canonical defaults so unchanged tunnels
// are not spuriously closed and re-registered on reload.
func tunnelDefEqual(a, b TunnelDef) bool {
	normHost := func(h string) string {
		if h == "" {
			return defaultLocalHost
		}
		return h
	}
	normProto := func(p string) string {
		if p == "" {
			return protocolHTTP
		}
		return strings.ToLower(p)
	}
	return a.Name == b.Name && a.VisitorEnv == b.VisitorEnv &&
		a.LocalPort == b.LocalPort &&
		normHost(a.LocalHost) == normHost(b.LocalHost) &&
		normProto(a.Protocol) == normProto(b.Protocol) &&
		a.Subdomain == b.Subdomain &&
		a.Hostname == b.Hostname &&
		a.PathPrefix == b.PathPrefix
}

// ReloadTunnels updates the active tunnel set based on a new list of definitions.
// New tunnels are registered, removed tunnels are closed via CloseRequest, and
// modified tunnels are closed and re-registered. The updated definitions are
// synced back to r.config.Tunnels so future reconnects preserve the reloaded set.
func (r *relayClient) ReloadTunnels(ctx context.Context, newDefs []TunnelDef) {
	r.changeMu.Lock()
	defer r.changeMu.Unlock()
	if err := r.checkReload(newDefs); err != nil {
		log.Error().Err(err).Msg("Keeping previous tunnels")
		return
	}
	r.mu.Lock()
	mux := r.mux
	// Persist the new desired tunnel set even while disconnected so the next
	// reconnect uses it.
	r.config.Tunnels = slices.Clone(newDefs)
	r.mu.Unlock()
	if mux == nil || mux.IsClosed() {
		log.Warn().Msg("ReloadTunnels: saved configuration for reconnect")
		return
	}

	r.singleTunnelMode.Store(false)

	r.activeTunnelsMu.RLock()
	current := make(map[string]*ActiveTunnel, len(r.activeTunnels))
	for k, v := range r.activeTunnels {
		current[k] = v
	}
	r.activeTunnelsMu.RUnlock()

	newSet := make(map[string]TunnelDef, len(newDefs))
	for _, d := range newDefs {
		newSet[d.Name] = d
	}

	// Close tunnels that were removed or modified.
	for name, at := range current {
		newDef, exists := newSet[name]
		if !exists {
			log.Info().Str("tunnel", name).Msg("Closing removed tunnel")
			if err := r.CloseTunnel(ctx, at.TunnelID, "config reload"); err != nil {
				log.Warn().Err(err).Str("tunnel", name).Msg("Failed to close removed tunnel")
			}
			r.activeTunnelsMu.Lock()
			delete(r.activeTunnels, name)
			delete(r.activeTunnelsByID, at.TunnelID)
			r.activeTunnelsMu.Unlock()
			continue
		}
		if !tunnelDefEqual(at.Def, newDef) {
			log.Info().Str("tunnel", name).Msg("Re-registering modified tunnel from config reload")
			if err := r.CloseTunnel(ctx, at.TunnelID, "config reload (modified)"); err != nil {
				log.Warn().Err(err).Str("tunnel", name).Msg("Failed to close modified tunnel")
			}
			r.activeTunnelsMu.Lock()
			delete(r.activeTunnels, name)
			delete(r.activeTunnelsByID, at.TunnelID)
			r.activeTunnelsMu.Unlock()
			delete(current, name)
		}
	}

	// Register tunnels that are new or were removed above for modification.
	for name, def := range newSet {
		if _, exists := current[name]; !exists {
			log.Info().Str("tunnel", name).Msg("Registering new tunnel from config reload")
			at, err := r.registerOneTunnel(ctx, def)
			if err != nil {
				log.Error().Err(err).Str("tunnel", name).Msg("Failed to register new tunnel")
				continue
			}
			r.activeTunnelsMu.Lock()
			r.activeTunnels[name] = at
			if at.TunnelID != "" {
				r.activeTunnelsByID[at.TunnelID] = at
			}
			r.activeTunnelsMu.Unlock()
		}
	}
}

// CreateTunnel registers a single new tunnel on an already-connected
// client and adds it to the active tunnel set (and r.config.Tunnels so
// reconnects preserve dynamically created tunnels).
func (r *relayClient) CreateTunnel(ctx context.Context, def TunnelDef) (*ActiveTunnel, error) {
	r.changeMu.Lock()
	defer r.changeMu.Unlock()
	if conflictsWithVisitor(def, r.config.Tunnels) {
		return nil, errors.New("cannot republish protected tunnel")
	}
	r.activeTunnelsMu.RLock()
	_, exists := r.activeTunnels[def.Name]
	r.activeTunnelsMu.RUnlock()
	if exists {
		return nil, fmt.Errorf("tunnel %q already exists", def.Name)
	}

	at, err := r.registerOneTunnel(ctx, def)
	if err != nil {
		return nil, err
	}

	r.singleTunnelMode.Store(false)
	r.activeTunnelsMu.Lock()
	if r.activeTunnels == nil {
		r.activeTunnels = make(map[string]*ActiveTunnel, 1)
	}
	if r.activeTunnelsByID == nil {
		r.activeTunnelsByID = make(map[string]*ActiveTunnel, 1)
	}
	r.activeTunnels[def.Name] = at
	if at.TunnelID != "" {
		r.activeTunnelsByID[at.TunnelID] = at
	}
	r.activeTunnelsMu.Unlock()

	r.mu.Lock()
	found := false
	for i := range r.config.Tunnels {
		if r.config.Tunnels[i].Name == def.Name {
			r.config.Tunnels[i] = def
			found = true
			break
		}
	}
	if !found {
		r.config.Tunnels = append(r.config.Tunnels, def)
	}
	r.mu.Unlock()

	return at, nil
}

// DeleteTunnel closes and removes a single active tunnel by name (and removes
// it from r.config.Tunnels so reconnects do not re-register it).
func (r *relayClient) DeleteTunnel(ctx context.Context, name string) error {
	r.changeMu.Lock()
	defer r.changeMu.Unlock()
	r.activeTunnelsMu.RLock()
	at, exists := r.activeTunnels[name]
	r.activeTunnelsMu.RUnlock()
	if !exists {
		return fmt.Errorf("tunnel %q not found", name)
	}

	if err := r.CloseTunnel(ctx, at.TunnelID, "removed via tunnels delete"); err != nil {
		return err
	}

	r.activeTunnelsMu.Lock()
	delete(r.activeTunnels, name)
	delete(r.activeTunnelsByID, at.TunnelID)
	r.activeTunnelsMu.Unlock()

	r.mu.Lock()
	filtered := r.config.Tunnels[:0]
	for _, d := range r.config.Tunnels {
		if d.Name != name {
			filtered = append(filtered, d)
		}
	}
	r.config.Tunnels = filtered
	r.mu.Unlock()

	return nil
}

// CloseAllTunnels gracefully closes every active tunnel (single- and
// multi-tunnel mode), best-effort. It's a no-op if not currently connected.
func (r *relayClient) CloseAllTunnels(ctx context.Context, reason string) {
	r.mu.Lock()
	mux := r.mux
	tunnelID := r.tunnelID
	r.mu.Unlock()

	if mux == nil || mux.IsClosed() {
		return
	}

	r.activeTunnelsMu.RLock()
	tunnels := make([]*ActiveTunnel, 0, len(r.activeTunnels))
	for _, at := range r.activeTunnels {
		tunnels = append(tunnels, at)
	}
	r.activeTunnelsMu.RUnlock()

	for _, at := range tunnels {
		if err := r.CloseTunnel(ctx, at.TunnelID, reason); err != nil {
			log.Debug().Err(err).Str("tunnel", at.Def.Name).Msg("Graceful tunnel close failed")
		}
	}
	// Single-tunnel mode fallback.
	if tunnelID != "" {
		if err := r.CloseTunnel(ctx, tunnelID, reason); err != nil {
			log.Debug().Err(err).Msg("Graceful tunnel close failed (proceeding with shutdown)")
		}
	}
}

// handleConnection handles an active connection. It blocks until the
// connection is lost (mux closed, e.g. due to network failure) or the
// application shuts down (ctx.Done() / closeCh), whichever happens
// first. This is what allows Run's reconnection loop to actually run
// after a connection drop — previously this only unblocked on
// application shutdown, so a dead mux never triggered a reconnect.
func (r *relayClient) handleConnection(ctx context.Context) {
	r.wg.Add(2)
	go r.acceptStreams(ctx)
	go r.heartbeatLoop(ctx)

	// Give any wired post-connect hook (P2P offer attempt) a chance to
	// run, tracked by the same WaitGroup this method waits on below —
	// see afterConnect's doc comment for why.
	if r.afterConnect != nil {
		r.wg.Go(func() { r.afterConnect(ctx) })
	}

	r.mu.Lock()
	mux := r.mux
	r.mu.Unlock()

	// Wait for whichever comes first: connection loss, app shutdown, or
	// explicit Close(). mux may be nil only in tests that skip connect().
	if mux != nil {
		select {
		case <-mux.CloseNotify():
		case <-ctx.Done():
		case <-r.closeCh:
		}
	} else {
		select {
		case <-ctx.Done():
		case <-r.closeCh:
		}
	}

	r.mu.Lock()
	if r.mux != nil {
		_ = r.mux.Close()
	}
	r.mu.Unlock()

	atomic.StoreUint32(&r.connected, 0)
	r.wg.Wait()
}

// acceptStreams accepts incoming streams from the server.
//
// Each accepted stream is serviced by its own goroutine (handleStream),
// bounded by config.MaxConcurrentStreams: a compromised or misbehaving
// server could otherwise open unbounded streams on this
// client's relay Mux and exhaust its goroutines/memory. A stream that
// arrives while already at the limit is closed immediately rather than
// queued, so the failure is fast and visible instead of adding unbounded
// latency.
func (r *relayClient) acceptStreams(ctx context.Context) {
	defer r.wg.Done()

	for {
		r.mu.Lock()
		mux := r.mux
		r.mu.Unlock()

		if mux == nil || mux.IsClosed() {
			return
		}

		stream, err := mux.AcceptStreamContext(ctx)
		if err != nil {
			if ctx.Err() != nil || mux.IsClosed() {
				return
			}
			log.Error().Err(err).Msg("Accept stream failed")
			continue
		}

		if r.config.MaxConcurrentStreams > 0 &&
			!tryIncrementBounded32(&r.activeStreams, int32(r.config.MaxConcurrentStreams)) {
			log.Warn().Int("limit", r.config.MaxConcurrentStreams).
				Msg("Concurrent stream limit reached, dropping inbound relay stream")
			_ = stream.Close()
			continue
		}

		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer atomic.AddInt32(&r.activeStreams, -1)
			r.handleStream(ctx, stream)
		}()
	}
}

// tryIncrementBounded32 atomically increments *counter and returns true,
// unless it is already >= limit, in which case it leaves *counter
// unchanged and returns false. Shared by relayClient.acceptStreams and
// p2pSession.acceptP2PStreams to bound concurrent inbound streams;
// mirrors the server-side pattern in pkg/server/proxy_service.go.
func tryIncrementBounded32(counter *int32, limit int32) bool {
	for {
		cur := atomic.LoadInt32(counter)
		if cur >= limit {
			return false
		}
		if atomic.CompareAndSwapInt32(counter, cur, cur+1) {
			return true
		}
	}
}

// handleStream handles an incoming stream from the server.
//
// A P2P peer-notification stream (opened by the server's notifyPeerOfP2P)
// may carry a P2PCandidates message — Symmetric+Symmetric NAT port
// prediction — ahead of the terminal P2POfferResponse, both length-prefixed
// via proto.WriteControlMessage. We therefore loop-read until we hit a
// message that concludes the exchange (StreamRequest or P2POfferResponse),
// rather than assuming a single read yields the whole exchange.
func (r *relayClient) handleStream(ctx context.Context, stream *tunnel.Stream) {
	defer stream.Close()

	var p2pCandidates []string

	for {
		msg, err := proto.ReadControlMessage(stream)
		if err != nil {
			if len(p2pCandidates) == 0 {
				log.Error().Err(err).Msg("Read stream request failed")
			}
			return
		}

		switch {
		case msg.StreamRequest != nil:
			req := msg.StreamRequest
			r.stats.addRequest()
			// Forward to local service.
			r.forwarder.forwardToLocal(ctx, stream, req)
			return

		case msg.P2PCandidates != nil:
			// Candidates typically arrive on this stream before the
			// P2POfferResponse below; buffer them here and hand the
			// accumulated list to onNotification once the offer response
			// arrives, so attemptP2P can probe them alongside the primary
			// peer endpoint during hole punching.
			p2pCandidates = append(p2pCandidates, msg.P2PCandidates.Candidates...)
			continue

		case msg.P2POfferResponse != nil:
			// Server is notifying us about a peer that wants to connect.
			if r.onNotification != nil {
				r.onNotification(ctx, r, msg.P2POfferResponse, p2pCandidates)
			}
			return

		default:
			log.Warn().Int("type", int(msg.Type)).Msg("Unexpected message type in stream")
			return
		}
	}
}

// ResolveLocalAddr returns the local host/port that a given stream request
// should be forwarded to. Single-tunnel mode uses a lock-free fast path;
// multi-tunnel mode performs an O(1) lookup in activeTunnelsByID.
func (r *relayClient) ResolveLocalAddr(tunnelID string) (host string, port int) {
	def := r.localTarget(tunnelID)
	return def.LocalHost, def.LocalPort
}

// Read the endpoint and its protocol under the same lock across reloads.
func (r *relayClient) localTarget(tunnelID string) TunnelDef {
	def := TunnelDef{LocalHost: r.config.LocalHost, LocalPort: r.config.LocalPort, Protocol: r.config.Protocol}
	if tunnelID != "" && !r.singleTunnelMode.Load() {
		r.activeTunnelsMu.RLock()
		if at := r.activeTunnelsByID[tunnelID]; at != nil {
			def = at.Def
		} else if len(r.activeTunnelsByID) != len(r.activeTunnels) {
			for _, at := range r.activeTunnels {
				if at.TunnelID == tunnelID {
					def = at.Def
					break
				}
			}
		}
		r.activeTunnelsMu.RUnlock()
	}
	if def.LocalHost == "" {
		def.LocalHost = defaultLocalHost
	}
	return def
}

// maxConsecutiveHeartbeatFailures is the number of consecutive failed
// pings after which the mux is force-closed to trigger reconnection.
// A single failed ping can be a transient hiccup, but repeated failures
// indicate a half-dead connection that will otherwise linger forever
// (acceptStreams/heartbeatLoop keep running against a connection that
// never delivers data).
const maxConsecutiveHeartbeatFailures = 3

// heartbeatLoop sends periodic heartbeats. After several consecutive
// failures it force-closes the mux so handleConnection's CloseNotify
// wait unblocks and Run can re-dial. It also watches the mux's own
// CloseNotify channel directly so it exits promptly if the mux dies for
// any other reason (e.g. the peer closing the connection), rather than
// waiting for the next heartbeat tick — this matters because
// handleConnection blocks on wg.Wait(), which includes this loop.
func (r *relayClient) heartbeatLoop(ctx context.Context) {
	defer r.wg.Done()

	if r.config.HeartbeatInterval <= 0 {
		return
	}

	r.mu.Lock()
	mux := r.mux
	r.mu.Unlock()
	if mux == nil {
		return
	}

	ticker := time.NewTicker(r.config.HeartbeatInterval)
	defer ticker.Stop()

	var pingID uint64
	var consecutiveFailures int

	for {
		select {
		case <-ticker.C:
			if mux.IsClosed() {
				return
			}

			pingID++
			if err := r.sendPing(ctx, pingID); err != nil {
				consecutiveFailures++
				log.Error().Err(err).Int("consecutive_failures", consecutiveFailures).Msg("Heartbeat failed")
				if consecutiveFailures >= maxConsecutiveHeartbeatFailures {
					log.Warn().Msg("Too many consecutive heartbeat failures, closing connection to trigger reconnect")
					_ = mux.Close()
					return
				}
				continue
			}
			consecutiveFailures = 0

		case <-mux.CloseNotify():
			return
		case <-ctx.Done():
			return
		case <-r.closeCh:
			return
		}
	}
}

// sendPing sends a ping to the server and validates the echoed PingID.
func (r *relayClient) sendPing(ctx context.Context, pingID uint64) error {
	timeout := r.config.HeartbeatTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	msg, err := r.doControlRPC(ctx, timeout, proto.NewPingRequest(pingID))
	if err != nil {
		return err
	}
	if msg.PingResponse == nil {
		return fmt.Errorf("unexpected pong message type: %d", msg.Type)
	}
	if msg.PingResponse.PingID != pingID {
		return fmt.Errorf("pong ID mismatch: sent %d, got %d", pingID, msg.PingResponse.PingID)
	}
	return nil
}

// RequestStats sends a StatsRequest to the server and returns the session statistics.
func (r *relayClient) RequestStats(ctx context.Context) (*proto.StatsResponse, error) {
	r.mu.Lock()
	sessionID := r.sessionID
	r.mu.Unlock()

	msg, err := r.doControlRPC(ctx, 10*time.Second, proto.NewStatsRequest(sessionID))
	if err != nil {
		return nil, err
	}
	if msg.StatsResponse == nil {
		return nil, fmt.Errorf("unexpected response type (expected stats response)")
	}
	return msg.StatsResponse, nil
}

// CloseTunnel sends a CloseRequest to the server to gracefully close a tunnel.
func (r *relayClient) CloseTunnel(ctx context.Context, tunnelID, reason string) error {
	msg, err := r.doControlRPC(ctx, 10*time.Second, proto.NewCloseRequest(tunnelID, reason))
	if err != nil {
		return err
	}
	if msg.CloseResponse == nil {
		return fmt.Errorf("unexpected response type (expected close response)")
	}
	if !msg.CloseResponse.Success {
		return fmt.Errorf("server rejected close request")
	}

	log.Info().
		Str("tunnel_id", tunnelID).
		Str("reason", reason).
		Msg("Tunnel closed successfully")

	return nil
}

// IsConnected returns whether the client is currently connected.
func (r *relayClient) IsConnected() bool {
	return atomic.LoadUint32(&r.connected) == 1
}

// Mux returns the current relay multiplexer, or nil if not connected.
func (r *relayClient) Mux() *tunnel.Mux {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.mux
}

// TunnelID returns this client's single-tunnel-mode tunnel ID.
func (r *relayClient) TunnelID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tunnelID
}

// PublicURL returns this client's single-tunnel-mode public URL.
func (r *relayClient) PublicURL() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.publicURL
}

// SessionID returns the server-assigned session ID (empty before
// authentication completes).
func (r *relayClient) SessionID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessionID
}

// Close closes the current mux and underlying connection, if any.
func (r *relayClient) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.mux != nil {
		_ = r.mux.Close()
	}
	if r.conn != nil {
		_ = r.conn.Close()
	}
}
