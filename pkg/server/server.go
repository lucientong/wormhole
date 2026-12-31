package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lucientong/wormhole/pkg/auth"
	"github.com/lucientong/wormhole/pkg/proto"
	"github.com/lucientong/wormhole/pkg/tunnel"
	"github.com/lucientong/wormhole/pkg/version"
	"github.com/rs/zerolog/log"
)

// defaultShutdownTimeout is used when Config.ShutdownTimeout is unset.
// It bounds how long Shutdown waits for http.Server.Shutdown
// to drain in-flight HTTP/admin requests before forcing them closed.
const defaultShutdownTimeout = 15 * time.Second

// Server is the wormhole server. It is the composition root for three
// independently-owned components: TunnelRegistry (which
// clients are connected and what routes they own), ProxyService (data
// forwarding: HTTP/WebSocket/TCP), and P2PBroker (`wormhole connect`
// signaling). Server itself is left holding only connection lifecycle,
// auth/rate-limiting, and the shared cross-cutting concerns (metrics,
// audit, stats) that all three components may need.
type Server struct {
	config Config

	// Listeners.
	tunnelListener    net.Listener
	httpListener      net.Listener
	adminListener     net.Listener
	challengeListener net.Listener

	// httpServer/adminServer/challengeServer are held so Shutdown can call their
	// Shutdown(ctx) instead of just closing the underlying listener or
	// deadlocking on closeWg.Wait().
	httpServer      *http.Server
	adminServer     *http.Server
	challengeServer *http.Server

	tlsManager *TLSManager
	adminAPI   *AdminAPI

	// registry/proxy/broker are held as their concrete types (not the
	// TunnelRegistry/ProxyService/P2PBroker interfaces) since Server is
	// the composition root that constructs them; other consumers
	// (HTTPHandler's successor, AdminAPI, tests) depend on the narrower
	// interfaces where that's useful.
	registry *tunnelRegistry
	proxy    *proxyService
	broker   *p2pBroker

	// Authentication.
	authenticator *auth.Auth
	rateLimiter   *auth.RateLimiter

	// Stats.
	stats Stats

	// Prometheus metrics (nil when EnableMetrics is false).
	metrics *Metrics

	// Audit logger (nil when AuditEnabled is false).
	auditLogger *auth.AuditLogger

	// listenersReady is closed once Start has bound tunnelListener,
	// httpListener and adminListener (and built httpServer/adminServer),
	// giving callers/tests a race-detector-safe way to wait for startup
	// instead of a fixed sleep.
	listenersReady chan struct{}

	// Shutdown.
	closed  uint32
	closeCh chan struct{}
	closeWg sync.WaitGroup

	// rootCtx/rootCancel back the lifecycle context handed to hot-path
	// operations deep in the call tree (auth handshake, port allocation,
	// P2P notification, TCP tunnel stream open) so Shutdown can
	// interrupt them immediately instead of leaving them to block out
	// their own fixed timeouts. Set by Start; nil until then, so
	// serverCtx() falls back to context.Background() for callers (mostly
	// unit tests) that invoke handlers directly without Start.
	rootCtx    context.Context
	rootCancel context.CancelFunc
}

// serverCtx returns the server's root lifecycle context:
// derived from the ctx passed to Start and canceled as the first step of
// Shutdown, so long-running or blocking operations initiated deep in the
// handler call tree (auth handshake waits, TCP port allocation, P2P
// notification stream opens) observe cancellation immediately instead of
// only via their own fixed timeouts. Returns context.Background() if
// called before Start (e.g. tests invoking handlers directly).
func (s *Server) serverCtx() context.Context {
	if s.rootCtx != nil {
		return s.rootCtx
	}
	return context.Background()
}

// ClientSession represents a connected client.
type ClientSession struct {
	ID        string
	Subdomain string
	Mux       *tunnel.Mux
	Tunnels   []*TunnelInfo
	// Remains set after deleting a protected tunnel. A still-owned session
	// subdomain must never fall through to a different public tunnel.
	strictRoutes bool
	CreatedAt    time.Time
	LastSeen     time.Time
	BytesIn      uint64
	BytesOut     uint64
	Requests     uint64

	// Authentication info.
	TeamName string
	Role     auth.Role

	// P2P info.
	P2PPublicAddr string
	P2PNATType    string
	P2PLocalAddr  string
	P2PPublicKey  string // ECDH public key (base64-encoded) for E2E encryption.
	P2PTunnelID   string // Tunnel ID from the latest P2P offer.

	// clusterRoutes records every cluster StateStore route entry this
	// client currently owns (connect-time subdomain plus any per-tunnel
	// hostname/path entries), so the heartbeat loop can periodically
	// re-register them to refresh their TTL without needing to
	// recompute what should still be registered from scratch.
	clusterRoutes []RouteEntry

	// activeDataStreams counts this client's own in-flight data-plane
	// streams, bounded by config.MaxStreamsPerClient independent
	// of the global activeDataStreams cap on ProxyService.
	activeDataStreams int32

	// activeControlStreams counts this client's own in-flight
	// control-plane streams (register/ping/stats/close/P2P-offer),
	// bounded by config.MaxControlStreamsPerClient — see
	// Server.handleClientStreams. Independent of activeDataStreams,
	// which only tracks data-plane traffic.
	activeControlStreams int32

	// httpPool caches persistent HTTP/1.1 keep-alive streams per tunnelID
	// (value type: chan *pooledHTTPStream, bounded by maxPooledHTTPStreams).
	httpReuse      bool
	httpPool       sync.Map
	httpPoolClosed atomic.Bool

	mu sync.Mutex
}

func (c *ClientSession) getOrCreateHTTPPool(tunnelID string) chan *pooledHTTPStream {
	if v, ok := c.httpPool.Load(tunnelID); ok {
		return v.(chan *pooledHTTPStream)
	}
	ch := make(chan *pooledHTTPStream, maxPooledHTTPStreams)
	actual, _ := c.httpPool.LoadOrStore(tunnelID, ch)
	return actual.(chan *pooledHTTPStream)
}

func (c *ClientSession) popHTTPStream(tunnelID string) *pooledHTTPStream {
	v, ok := c.httpPool.Load(tunnelID)
	if !ok {
		return nil
	}
	ch := v.(chan *pooledHTTPStream)
	for {
		select {
		case ps := <-ch:
			if ps.stream.IsClosed() || time.Since(ps.idleSince) >= pooledStreamMaxIdle {
				closePooledHTTPStream(ps)
				continue
			}
			return ps
		default:
			return nil
		}
	}
}

func (c *ClientSession) putHTTPStream(tunnelID string, ps *pooledHTTPStream) bool {
	// Serialize admission with removeTunnelFromClient. A response finishing
	// after route removal must not recreate the deleted pool.
	c.mu.Lock()
	defer c.mu.Unlock()
	if tunnelID != "" && !slices.ContainsFunc(c.Tunnels, func(t *TunnelInfo) bool { return t.ID == tunnelID }) {
		return false
	}
	if c.httpPoolClosed.Load() || ps.stream.IsClosed() {
		return false
	}
	ch := c.getOrCreateHTTPPool(tunnelID)
	select {
	case ch <- ps:
		if c.httpPoolClosed.Load() {
			c.drainHTTPPoolChannel(ch)
		}
		return true
	default:
		return false
	}
}

func (c *ClientSession) drainHTTPPoolChannel(ch chan *pooledHTTPStream) {
	for {
		select {
		case ps := <-ch:
			closePooledHTTPStream(ps)
		default:
			return
		}
	}
}

func (c *ClientSession) drainHTTPPool() {
	c.httpPoolClosed.Store(true)
	c.httpPool.Range(func(_, v any) bool {
		c.drainHTTPPoolChannel(v.(chan *pooledHTTPStream))
		return true
	})
}

// remoteAddr returns the client's remote network address for audit
// logging, or "" if unavailable (e.g. in unit tests with no real Mux).
func (c *ClientSession) remoteAddr() string {
	if c.Mux == nil {
		return ""
	}
	if addr := c.Mux.RemoteAddr(); addr != nil {
		return addr.String()
	}
	return ""
}

// TunnelInfo contains information about a tunnel.
type TunnelInfo struct {
	streamingHTTP bool
	visitorDigest []byte
	ID            string
	LocalPort     uint32
	Protocol      proto.Protocol
	PublicURL     string
	TCPPort       uint32
	CreatedAt     time.Time

	// Routing metadata, used to disambiguate which tunnel a given HTTP
	// request targets when a client has registered multiple tunnels
	// (see ProxyService.resolveTunnelID), and to clean up the
	// corresponding Router entries when this tunnel is individually closed.
	Subdomain  string
	Hostname   string
	PathPrefix string
}

// Stats contains server statistics.
type Stats struct {
	ActiveClients uint64
	TotalClients  uint64
	ActiveTunnels uint64
	BytesIn       uint64
	BytesOut      uint64
	Requests      uint64
	StartTime     time.Time
}

// NewServer creates a new server instance.
func NewServer(config Config) *Server {
	applyClusterNodeIDDefault(&config)

	s := &Server{
		config:         config,
		closeCh:        make(chan struct{}),
		listenersReady: make(chan struct{}),
		stats: Stats{
			StartTime: time.Now(),
		},
	}

	// Initialize Prometheus metrics first: TunnelRegistry optionally
	// reports cluster route sync/conflict counters into it.
	if config.EnableMetrics {
		s.metrics = NewMetrics()
		log.Info().Msg("Prometheus metrics enabled")
	}

	// TunnelRegistry owns the router, client directory, TCP port
	// allocator and (if configured) the cluster state store.
	s.registry = newTunnelRegistry(config, s.metrics)

	// Initialize audit logger.
	if config.AuditEnabled {
		auditStore := initAuditStore(config)
		s.auditLogger = auth.NewAuditLogger(auth.AuditLoggerConfig{
			Enabled: true,
			Store:   auditStore,
		})
		log.Info().
			Str("persistence", string(config.AuditPersistence)).
			Msg("Audit logging enabled")
	}

	// ProxyService (data plane) and P2PBroker (`wormhole connect`
	// signaling) both depend on the registry for route/peer resolution,
	// plus the metrics/audit logger just initialized above.
	s.proxy = newProxyService(s.registry.router, s.registry, config, s.metrics, &s.stats, s.serverCtx)
	s.broker = newP2PBroker(s.registry, s.metrics, s.auditLogger, s.serverCtx)

	s.tlsManager = NewTLSManager(config)
	s.adminAPI = NewAdminAPI(s)

	// Initialize authentication.
	if config.RequireAuth {
		switch {
		case config.AuthSecret != "":
			store := initAuthStore(config)
			a, err := auth.New(auth.Config{
				Secret:        []byte(config.AuthSecret),
				AllowedTokens: config.AuthTokens,
				Store:         store,
			})
			if err != nil {
				_ = store.Close()
				log.Fatal().Err(err).Msg("Failed to initialize authentication")
			}
			s.authenticator = a
			log.Info().Msg("Authentication enabled (HMAC + simple token mode)")
		case len(config.AuthTokens) > 0:
			s.authenticator = auth.NewSimple(config.AuthTokens)
			log.Info().Int("tokens", len(config.AuthTokens)).Msg("Authentication enabled (simple token mode)")
		case config.OIDCIssuer != "":
			store := initAuthStore(config)
			ephemeralSecret := make([]byte, 32)
			if _, err := rand.Read(ephemeralSecret); err != nil {
				_ = store.Close()
				log.Fatal().Err(err).Msg("Failed to generate ephemeral auth secret for OIDC-only mode")
			}
			a, err := auth.New(auth.Config{
				Secret: ephemeralSecret,
				Store:  store,
			})
			if err != nil {
				_ = store.Close()
				log.Fatal().Err(err).Msg("Failed to initialize OIDC authentication")
			}
			s.authenticator = a
			log.Info().Msg("Authentication enabled (OIDC-only mode)")
		default:
			log.Warn().Msg("RequireAuth is true but no tokens, secret, or OIDC issuer configured — all connections will be rejected")
		}

		// Initialize rate limiter for auth failures.
		if config.RateLimitEnabled {
			s.rateLimiter = auth.NewRateLimiter(auth.RateLimitConfig{
				MaxFailures:     config.RateLimitMaxFailures,
				Window:          config.RateLimitWindow,
				BlockDuration:   config.RateLimitBlockDuration,
				CleanupInterval: 1 * time.Minute,
			})
			log.Info().
				Int("max_failures", config.RateLimitMaxFailures).
				Dur("window", config.RateLimitWindow).
				Dur("block_duration", config.RateLimitBlockDuration).
				Msg("Authentication rate limiting enabled")
		}

		// Initialize OIDC validator (if configured). This must come after
		// s.authenticator is constructed above — it previously ran before
		// the authenticator existed, so the `s.authenticator != nil` guard
		// was always false and OIDC was silently never wired up server-side
		// no matter what --oidc-issuer was set to (uncovered by any test).
		if config.OIDCIssuer != "" && s.authenticator != nil {
			oidcCfg := auth.OIDCConfig{
				Issuer:   config.OIDCIssuer,
				ClientID: config.OIDCClientID,
				ClaimMapping: auth.OIDCClaimMapping{
					TeamClaim:      config.OIDCTeamClaim,
					RoleClaim:      config.OIDCRoleClaim,
					DefaultRole:    auth.RoleMember,
					AllowAdminRole: config.OIDCAllowAdminRole,
				},
			}
			if v, err := auth.NewOIDCValidator(oidcCfg); err != nil {
				log.Fatal().Err(err).Msg("Failed to initialize OIDC validator")
			} else {
				s.authenticator.SetOIDCValidator(v)
				log.Info().
					Str("issuer", config.OIDCIssuer).
					Str("client_id", config.OIDCClientID).
					Msg("OIDC JWT validation enabled")
			}
		}
	}

	return s
}

// applyClusterNodeIDDefault makes ClusterNodeID actually default to the
// hostname, as documented: without it, an operator who enables
// clustering without explicitly setting --cluster-node-id got an empty
// NodeID, which breaks isLocalNode() (every route looks "remote") and
// produces ambiguous wormhole:node: entries in the state store if more
// than one such node exists. Falls back to os.Hostname() only when
// clustering is actually enabled, to avoid a surprising hostname leak for
// single-node setups.
func applyClusterNodeIDDefault(config *Config) {
	if config.ClusterStateBackend == "" || config.ClusterNodeID != "" {
		return
	}
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		log.Warn().Err(err).Msg("Cluster: ClusterNodeID not set and hostname lookup failed; " +
			"node identity will be empty, which breaks cross-node route ownership checks")
		return
	}
	config.ClusterNodeID = hostname
	log.Info().Str("cluster_node_id", hostname).
		Msg("Cluster: ClusterNodeID not set, defaulting to hostname")
}

// bindListeners prepares every socket before publishing readiness. The caller
// closes any partially opened listeners on error, before starting Serve loops.
func (s *Server) bindListeners(ctx context.Context, challengeAddr string) error {
	var cfg *tls.Config
	var err error
	if s.config.TLSEnabled || s.config.TunnelTLSEnabled {
		cfg, err = s.tlsManager.enabledTLSConfig()
		if err != nil {
			if s.config.TunnelTLSEnabled {
				return fmt.Errorf("%w: tunnel control channel TLS required: %w", ErrTLSConfig, err)
			}
			return fmt.Errorf("%w: HTTP TLS required: %w", ErrTLSConfig, err)
		}
	}

	lc := net.ListenConfig{}
	s.tunnelListener, err = lc.Listen(ctx, "tcp", s.config.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen tunnel: %w", err)
	}
	if s.config.TunnelTLSEnabled {
		s.tunnelListener = tls.NewListener(s.tunnelListener, cfg.Clone())
	}
	s.httpListener, err = lc.Listen(ctx, "tcp", s.config.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen http: %w", err)
	}
	if s.config.TLSEnabled {
		s.httpListener = tls.NewListener(s.httpListener, cfg.Clone())
	}
	s.adminListener, err = lc.Listen(ctx, "tcp", s.config.AdminAddr)
	if err != nil {
		return fmt.Errorf("listen admin: %w", err)
	}
	if cfg != nil && s.config.AutoTLS {
		s.challengeListener, err = lc.Listen(ctx, "tcp", challengeAddr)
		if err != nil {
			return fmt.Errorf("listen ACME HTTP-01: %w", err)
		}
	}
	return ctx.Err()
}

// Start starts the server. A startup failure shuts the server down.
func (s *Server) Start(ctx context.Context) error {
	return s.start(ctx, ":80")
}

func (s *Server) start(ctx context.Context, challengeAddr string) error {
	if s.isClosed() {
		return net.ErrClosed
	}
	// Derive the root lifecycle context up front so every
	// goroutine spawned below (and the handlers they call, several
	// layers deep) can observe cancellation the instant Shutdown runs,
	// rather than only via their own AuthTimeout/etc. deadlines.
	s.rootCtx, s.rootCancel = context.WithCancel(ctx)

	log.Info().
		Str("tunnel_addr", s.config.ListenAddr).
		Str("http_addr", s.config.HTTPAddr).
		Str("admin_addr", s.config.AdminAddr).
		Str("domain", s.config.Domain).
		Bool("tls", s.config.TLSEnabled).
		Msg("Starting Wormhole server")

	if err := s.bindListeners(ctx, challengeAddr); err != nil {
		// Serve has not taken ownership of these sockets yet.
		for _, ln := range []net.Listener{s.httpListener, s.adminListener, s.challengeListener} {
			if ln != nil {
				_ = ln.Close()
			}
		}
		if s.beginShutdown() {
			s.closeAncillaryResources()
		}
		return err
	}

	// Build the *http.Server instances synchronously, before the
	// goroutines that call Serve() on them are spawned below, so
	// Shutdown can safely read s.httpServer/s.adminServer
	// without racing their assignment.
	s.httpServer = &http.Server{
		Handler:        s.proxy,
		ReadTimeout:    s.config.ReadTimeout,
		WriteTimeout:   s.config.WriteTimeout,
		IdleTimeout:    s.config.IdleTimeout,
		MaxHeaderBytes: 1 << 20, // 1 MB — mitigate large-header DoS.
	}
	s.adminServer = &http.Server{
		Handler:        s.adminAPI.Handler(),
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		MaxHeaderBytes: 1 << 20, // 1 MB — mitigate large-header DoS.
	}

	// Start ACME HTTP-01 challenge server if AutoTLS is enabled. This is
	// needed whenever *either* the HTTP or the tunnel listener sources its
	// certificate from AutoTLS. Store challengeServer on Server so Shutdown
	// can stop it cleanly before closeWg.Wait().
	if s.challengeListener != nil {
		s.challengeServer = &http.Server{
			Addr:         challengeAddr,
			Handler:      s.tlsManager.HTTPChallengeHandler(),
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
		}
		s.closeWg.Add(1)
		go s.serveACMEChallenge()
	}

	// Start cluster heartbeat (no-op for single-node / nil store).
	s.registry.StartHeartbeat(ctx)

	// Periodically purge expired entries from the token revocation
	// blacklist, so it (and, with SQLite persistence, its backing table)
	// doesn't grow without bound over the life of a long-running server.
	if s.authenticator != nil {
		s.closeWg.Add(1)
		go s.runRevokedTokenCleanup()
	}

	// Periodically purge audit events older than the configured
	// retention window, so long-running servers with --audit enabled don't
	// grow the (potentially SQLite-backed) audit log without bound.
	if s.auditLogger != nil && s.config.AuditRetentionDays > 0 {
		s.closeWg.Add(1)
		go s.runAuditRetention()
	}

	// Start accept loops.
	s.closeWg.Add(3)
	go s.acceptTunnelLoop() //nolint:contextcheck // tunnel accept loop runs as background goroutine
	go s.serveHTTP()
	go s.serveAdmin()
	close(s.listenersReady)

	log.Info().Msg("Server started successfully")

	// Wait for shutdown.
	<-ctx.Done()
	// ctx is already Done here, so there's nothing meaningful left to
	// propagate to Shutdown; it deliberately derives its own bounded
	// context.WithTimeout(context.Background(), ShutdownTimeout) for the
	// graceful drain instead.
	return s.Shutdown() //nolint:contextcheck // ctx already canceled; Shutdown uses its own bounded timeout
}

// beginShutdown cancels the shared lifecycle and stops tunnel accepts.
// Only the first caller owns the remaining cleanup.
func (s *Server) beginShutdown() bool {
	if !atomic.CompareAndSwapUint32(&s.closed, 0, 1) {
		return false
	}

	log.Info().Msg("Shutting down server...")
	close(s.closeCh)
	// Cancel the root context first so anything blocked on it deep
	// in the handler tree (auth stream accept, TCP port allocation, P2P
	// notify stream open) unblocks immediately instead of running out
	// its own fixed timeout while the rest of Shutdown proceeds below.
	if s.rootCancel != nil {
		s.rootCancel()
	}

	// Close the tunnel listener directly: it's a raw net.Listener (the
	// tunnel protocol is our own framing, not net/http), so there's no
	// http.Server to ask for a graceful drain.
	if s.tunnelListener != nil {
		_ = s.tunnelListener.Close()
	}

	return true
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown() error {
	if !s.beginShutdown() {
		return nil
	}

	// Gracefully drain the HTTP and admin API servers: unlike
	// closing the listener directly, http.Server.Shutdown(ctx) stops
	// accepting new connections immediately but lets in-flight handlers
	// finish (up to ShutdownTimeout) before returning, so a request that's
	// mid-flight when an operator sends SIGTERM completes normally instead
	// of getting its connection yanked out from under it.
	s.drainHTTPServers()

	s.closeAncillaryResources()

	// Close all clients.
	for _, client := range s.registry.Snapshot() {
		_ = client.Mux.Close()
	}

	s.closeWg.Wait()
	log.Info().Msg("Server shutdown complete")
	return nil
}

// drainHTTPServers gracefully shuts down the HTTP and admin API servers
// within Config.ShutdownTimeout (or defaultShutdownTimeout), falling back
// to a hard Close for whichever one doesn't drain in time. Split out of
// Shutdown to keep its cyclomatic complexity in check.
func (s *Server) drainHTTPServers() {
	shutdownTimeout := s.config.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = defaultShutdownTimeout
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	var httpShutdownWg sync.WaitGroup
	if s.httpServer != nil {
		httpShutdownWg.Go(func() {
			if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
				log.Warn().Err(err).Msg("HTTP server did not shut down gracefully within ShutdownTimeout; forcing close")
				_ = s.httpServer.Close()
			}
		})
	}
	if s.adminServer != nil {
		httpShutdownWg.Go(func() {
			if err := s.adminServer.Shutdown(shutdownCtx); err != nil {
				log.Warn().Err(err).Msg("Admin server did not shut down gracefully within ShutdownTimeout; forcing close")
				_ = s.adminServer.Close()
			}
		})
	}
	if s.challengeServer != nil {
		httpShutdownWg.Go(func() {
			if err := s.challengeServer.Shutdown(shutdownCtx); err != nil {
				log.Warn().Err(err).Msg("ACME challenge server did not shut down gracefully within ShutdownTimeout; forcing close")
				_ = s.challengeServer.Close()
			}
		})
	}
	httpShutdownWg.Wait()
}

// closeAncillaryResources closes the server's supporting subsystems
// (TunnelRegistry — port allocator + cluster state store —, rate limiter,
// authenticator, audit store) as part of Shutdown. Split out to keep
// Shutdown's cyclomatic complexity in check.
func (s *Server) closeAncillaryResources() {
	s.registry.Close()

	if s.rateLimiter != nil {
		s.rateLimiter.Close()
	}

	if s.authenticator != nil {
		_ = s.authenticator.Close()
	}

	if s.auditLogger != nil {
		if store := s.auditLogger.Store(); store != nil {
			_ = store.Close()
		}
	}
}

// acceptTunnelLoop accepts new client connections.
func (s *Server) acceptTunnelLoop() {
	defer s.closeWg.Done()

	for {
		conn, err := s.tunnelListener.Accept()
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			log.Error().Err(err).Msg("Accept tunnel connection failed")
			continue
		}

		go s.handleClient(conn)
	}
}

// handshakeTunnel completes lazy TLS negotiation before the mux can
// register a session, even when tunnel authentication is disabled.
func (s *Server) handshakeTunnel(conn net.Conn) error {
	secure, ok := conn.(*tls.Conn)
	if !ok {
		return nil
	}
	timeout := s.config.AuthTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(s.serverCtx(), timeout)
	defer cancel()
	return secure.HandshakeContext(ctx)
}

// handleClient handles a new client connection.
func (s *Server) handleClient(conn net.Conn) {
	remoteAddr := conn.RemoteAddr().String()
	log.Info().Str("remote", remoteAddr).Msg("New client connection")

	// Extract IP for rate limiting (strip port).
	clientIP := extractIP(remoteAddr)

	// Check rate limit before proceeding.
	if s.rateLimiter != nil && s.rateLimiter.IsBlocked(clientIP) {
		log.Warn().Str("ip", clientIP).Msg("Connection rejected: IP is blocked due to auth failures")
		_ = conn.Close()
		return
	}

	// Check server capacity.
	if s.config.MaxClients > 0 && s.registry.Count() >= s.config.MaxClients {
		log.Warn().
			Str("ip", clientIP).
			Int("max_clients", s.config.MaxClients).
			Int("current", s.registry.Count()).
			Msg("Connection rejected: server at capacity")
		_ = conn.Close()
		return
	}

	if err := s.handshakeTunnel(conn); err != nil {
		_ = conn.Close()
		return
	}

	// Create multiplexer.
	mux, err := tunnel.Server(conn, s.config.MuxConfig)
	if err != nil {
		log.Error().Err(err).Str("remote", remoteAddr).Msg("Failed to create mux")
		_ = conn.Close()
		return
	}

	// Generate session ID early so auth response carries the same ID we register with.
	sessionID := generateID()

	// Perform authentication handshake (if required).
	teamName, role, subdomain, httpReuse, authOK := s.handleClientAuth(mux, sessionID, clientIP, remoteAddr)
	if !authOK {
		s.drainAuthFailure(mux)
		_ = mux.Close()
		return
	}

	// Record successful authentication events, not just failures, so the
	// audit trail can answer "who successfully authenticated, from where,
	// and when", not just who failed.
	if s.config.RequireAuth && s.auditLogger != nil {
		s.auditLogger.LogAuthSuccess(clientIP, teamName, role, sessionID, subdomain)
	}

	// Generate subdomain (if not set by auth).
	if subdomain == "" {
		subdomain = s.generateUniqueSubdomain()
	}

	// Create client session.
	client := &ClientSession{
		ID:        sessionID,
		httpReuse: httpReuse,
		Subdomain: subdomain,
		Mux:       mux,
		TeamName:  teamName,
		Role:      role,
		CreatedAt: time.Now(),
		LastSeen:  time.Now(),
	}

	// Register route via TunnelRegistry and (if clustered) the shared
	// state store *before* exposing the client anywhere else. A subdomain
	// conflict here must reject the connection rather than merely log it
	// and proceed — the client has already been told (in the
	// AuthResponse) that it owns `subdomain`, so silently letting it
	// through would leave it believing the tunnel is live while
	// receiving zero traffic. Reject the connection instead so the
	// client's reconnect/retry logic
	// kicks in. On success, registerClientRoute also adds client to the
	// registry's directory.
	if !s.registerClientRoute(client, clientIP) {
		_ = mux.Close()
		return
	}

	atomic.AddUint64(&s.stats.ActiveClients, 1)
	atomic.AddUint64(&s.stats.TotalClients, 1)
	if s.metrics != nil {
		s.metrics.ActiveClients.Inc()
		s.metrics.ConnectionsTotal.Inc()
	}

	log.Info().
		Str("session_id", sessionID).
		Str("subdomain", subdomain).
		Str("remote", remoteAddr).
		Msg("Client registered")

	if s.auditLogger != nil {
		s.auditLogger.LogClientConnected(clientIP, sessionID, subdomain, teamName, role)
	}

	connectedAt := time.Now()

	// Handle client streams.
	s.handleClientStreams(client)

	// Client disconnected — clean up.
	s.removeClient(client)

	if s.auditLogger != nil {
		s.auditLogger.LogClientDisconnected(sessionID, subdomain, time.Since(connectedAt))
	}

	log.Info().
		Str("session_id", sessionID).
		Str("subdomain", subdomain).
		Msg("Client disconnected")
}

// registerClientRoute is a thin wrapper around
// TunnelRegistry.registerClientRoute that additionally records an audit
// event on rejection — audit logging is a Server-level cross-cutting
// concern the registry itself doesn't need to know about.
func (s *Server) registerClientRoute(client *ClientSession, clientIP string) bool {
	ok, reason := s.registry.registerClientRoute(client)
	if !ok && s.auditLogger != nil {
		s.auditLogger.LogAuthFailure(clientIP, reason)
	}
	return ok
}

// handleClientAuth performs the authentication handshake for a new client.
// Returns (teamName, role, subdomain, httpReuse, ok). If ok is false, the caller should close the mux.
func (s *Server) handleClientAuth(mux *tunnel.Mux, sessionID, clientIP, remoteAddr string) (string, auth.Role, string, bool, bool) {
	if !s.config.RequireAuth {
		return "", "", "", false, true
	}
	if s.authenticator == nil {
		// Fail closed: never allow unauthenticated access when RequireAuth is enabled.
		log.Error().Str("remote", remoteAddr).Msg("Authentication required but authenticator is not initialized — rejecting connection")
		if s.auditLogger != nil {
			s.auditLogger.LogAuthFailure(clientIP, "authenticator not initialized")
		}
		return "", "", "", false, false
	}

	claims, subdomain, authErr := s.authenticateClient(mux, sessionID)
	if authErr != nil {
		log.Warn().Err(authErr).Str("remote", remoteAddr).Msg("Authentication failed")

		// Record auth failure for rate limiting.
		if s.rateLimiter != nil {
			blocked := s.rateLimiter.RecordFailure(clientIP)
			if blocked {
				log.Warn().Str("ip", clientIP).Msg("IP blocked due to repeated auth failures")
				// Record the escalation to an IP-level block in the audit
				// trail too, not just the individual auth_failure events.
				if s.auditLogger != nil {
					s.auditLogger.LogIPBlocked(clientIP, s.config.RateLimitMaxFailures)
				}
			}
		}

		// Record auth failure metric.
		if s.metrics != nil {
			s.metrics.AuthAttemptsTotal.WithLabelValues("failure").Inc()
		}

		if s.auditLogger != nil {
			s.auditLogger.LogAuthFailure(clientIP, authErr.Error())
		}

		return "", "", "", false, false
	}

	// Auth successful — clear any failure history.
	if s.rateLimiter != nil {
		s.rateLimiter.RecordSuccess(clientIP)
	}

	// Record auth success metric.
	if s.metrics != nil {
		s.metrics.AuthAttemptsTotal.WithLabelValues("success").Inc()
	}

	log.Info().
		Str("team", claims.TeamName).
		Str("role", string(claims.Role)).
		Str("remote", remoteAddr).
		Msg("Client authenticated")

	return claims.TeamName, claims.Role, subdomain, claims.httpReuse, true
}

type authenticatedPeer struct {
	*auth.Claims
	httpReuse bool
}

// authenticateClient performs the authentication handshake with a client.
// It waits for an AuthRequest on the first stream and responds with AuthResponse.
// The sessionID parameter is the pre-generated ID to include in the response.
func (s *Server) authenticateClient(mux *tunnel.Mux, sessionID string) (*authenticatedPeer, string, error) {
	// Accept the auth stream with a timeout, bounded on the short side by
	// AuthTimeout and on the long side by server shutdown: a
	// client mid-handshake when the server shuts down no longer holds up
	// the accept for the full AuthTimeout.
	ctx, cancel := context.WithTimeout(s.serverCtx(), s.config.AuthTimeout)
	defer cancel()

	stream, err := mux.AcceptStreamContext(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("accept auth stream: %w", err)
	}
	defer stream.Close()

	// Set read deadline.
	if deadlineErr := stream.SetDeadline(time.Now().Add(s.config.AuthTimeout)); deadlineErr != nil {
		return nil, "", fmt.Errorf("set auth deadline: %w", deadlineErr)
	}

	// Read auth request. ReadContext additionally wakes up on ctx
	// cancellation, so a shutdown mid-handshake unblocks this immediately
	// rather than waiting out the AuthTimeout deadline set above.
	buf := make([]byte, 4096)
	n, err := stream.ReadContext(ctx, buf)
	if err != nil {
		return nil, "", fmt.Errorf("read auth request: %w", err)
	}

	msg, err := proto.DecodeControlMessage(buf[:n])
	if err != nil {
		return nil, "", fmt.Errorf("decode auth request: %w", err)
	}

	if msg.Type != proto.MessageTypeAuthRequest || msg.AuthRequest == nil {
		s.sendAuthFailure(stream, "expected auth request")
		return nil, "", fmt.Errorf("expected auth request, got type %d", msg.Type)
	}

	authReq := msg.AuthRequest

	// Reject clients reporting a version older than MinClientVersion, if
	// configured. Unparseable versions (e.g. "dev" builds) are
	// never rejected — see Config.MinClientVersion doc.
	if rejectMsg := s.checkClientVersion(authReq.Version); rejectMsg != "" {
		s.sendAuthFailure(stream, rejectMsg)
		return nil, "", fmt.Errorf("client version %q rejected: %s", authReq.Version, rejectMsg)
	}

	// Validate token. The specific reason (expired / revoked / malformed /
	// revocation-store outage) is kept server-side only: returning it to the
	// client would let an attacker enumerate token state. The client always
	// sees a generic "authentication failed" and the detail is logged and
	// carried in the returned error for the caller's own logging/audit.
	claims, err := s.authenticator.ValidateToken(authReq.Token)
	if err != nil {
		log.Warn().Err(err).Msg("Authentication failed: token validation rejected")
		s.sendAuthFailure(stream, "authentication failed")
		return nil, "", fmt.Errorf("validate token: %w", err)
	}

	// Check connect permission.
	if !auth.HasPermission(claims, auth.PermissionConnect) {
		s.sendAuthFailure(stream, "insufficient permissions")
		return nil, "", fmt.Errorf("role %s lacks connect permission", claims.Role)
	}

	// Generate subdomain from auth request (or assign a random one).
	// A client-supplied subdomain must be a valid DNS label; reject
	// malformed values rather than letting them reach the router/state
	// store or logs.
	subdomain := authReq.Subdomain
	switch {
	case subdomain == "":
		subdomain = s.generateUniqueSubdomain()
	case !isValidSubdomainLabel(subdomain):
		s.sendAuthFailure(stream, "invalid subdomain")
		return nil, "", fmt.Errorf("invalid subdomain requested: %q", subdomain)
	case s.isReservedSubdomain(subdomain, claims.Role):
		s.sendAuthFailure(stream, "subdomain is reserved")
		return nil, "", fmt.Errorf("reserved subdomain requested: %q", subdomain)
	}

	// Send success response with the pre-generated session ID and this
	// node's real feature set, so clients can gate optional
	// behavior (e.g. P2P offers) on what the server actually supports
	// instead of assuming.
	resp := proto.NewAuthResponse(true, "", subdomain, "", sessionID)
	resp.AuthResponse.Capabilities = s.capabilities()
	data, err := resp.Encode()
	if err != nil {
		return nil, "", fmt.Errorf("encode auth response: %w", err)
	}
	if _, writeErr := stream.Write(data); writeErr != nil {
		return nil, "", fmt.Errorf("write auth response: %w", writeErr)
	}

	log.Debug().
		Str("team", claims.TeamName).
		Str("role", string(claims.Role)).
		Str("version", authReq.Version).
		Str("subdomain", subdomain).
		Msg("Authentication successful")

	return &authenticatedPeer{Claims: claims, httpReuse: slices.Contains(authReq.Capabilities, proto.HTTPStreamReuse)}, subdomain, nil
}

func (s *Server) drainAuthFailure(mux *tunnel.Mux) {
	// handleClientAuth has already recorded the failure and rate limit.
	// The reply and stream close are queued asynchronously. Allow a
	// bounded drain until the rejected peer disconnects or we stop.
	select {
	case <-mux.CloseNotify():
	case <-s.serverCtx().Done():
	case <-time.After(250 * time.Millisecond):
	}
}

// sendAuthFailure encodes and best-effort writes a failure AuthResponse
// to the auth stream. Errors are intentionally swallowed: the caller
// already has (or is about to construct) a more specific error to
// return, and the peer will observe the closed/EOF'd stream either way
// if the write itself fails.
func (s *Server) sendAuthFailure(stream *tunnel.Stream, reason string) {
	resp := proto.NewAuthResponse(false, reason, "", "", "")
	if data, encErr := resp.Encode(); encErr == nil {
		ctx, cancel := context.WithTimeout(s.serverCtx(), 100*time.Millisecond)
		defer cancel()
		_, _ = stream.WriteContext(ctx, data)
	}
}

// checkClientVersion returns a non-empty human-readable rejection reason
// if clientVersion is older than Config.MinClientVersion, and "" if the
// client should be allowed to proceed (either the check is disabled, the
// client is new enough, or the version isn't a parseable semver — e.g. a
// "dev" build, which we always allow rather than guess).
func (s *Server) checkClientVersion(clientVersion string) string {
	if s.config.MinClientVersion == "" {
		return ""
	}
	cmp, err := version.Compare(clientVersion, s.config.MinClientVersion)
	if err != nil || cmp >= 0 {
		return ""
	}
	return fmt.Sprintf("client version %s is older than the minimum supported version %s; please upgrade wormhole",
		clientVersion, s.config.MinClientVersion)
}

// capabilities returns the set of optional protocol features this server
// instance actually supports, reported to clients via
// AuthResponse.Capabilities so they can gate optional behavior instead of
// assuming a fixed feature set. "p2p" and "multi-tunnel" relay/routing are
// unconditional server-side; cluster/audit reflect this node's config.
func (s *Server) capabilities() []string {
	caps := []string{"p2p", "multi-tunnel", proto.HTTPStreamReuse}
	if s.registry.stateStore != nil {
		caps = append(caps, "cluster")
	}
	if s.auditLogger != nil {
		caps = append(caps, "audit")
	}
	return caps
}

// handleClientStreams handles streams from a client.
//
// Unlike data-plane streams (bounded by MaxConcurrentStreams/
// MaxStreamsPerClient in proxyService), these are the client's own
// control-plane requests — register/ping/stats/close/P2P-offer — over its
// own relay Mux. Without a cap here, a compromised or buggy client could
// open unbounded control streams on its own connection and exhaust server
// goroutines/memory without ever touching the data-plane limits. A
// saturated client just has this stream dropped immediately
// rather than queued, so the client sees a fast failure instead of
// unbounded added latency.
func (s *Server) handleClientStreams(client *ClientSession) {
	for {
		stream, err := client.Mux.AcceptStream()
		if err != nil {
			if !client.Mux.IsClosed() {
				log.Error().Err(err).Str("client", client.ID).Msg("Accept stream failed")
			}
			return
		}

		if s.config.MaxControlStreamsPerClient > 0 &&
			!tryIncrementBounded32(&client.activeControlStreams, int32(s.config.MaxControlStreamsPerClient)) {
			log.Warn().Str("client", client.ID).
				Int("limit", s.config.MaxControlStreamsPerClient).
				Msg("Control-plane stream limit reached for client, dropping stream")
			_ = stream.Close()
			continue
		}

		go func() {
			defer atomic.AddInt32(&client.activeControlStreams, -1)
			s.handleClientStream(client, stream)
		}()
	}
}

const (
	controlReadTimeout    = 30 * time.Second
	maxControlMessageRead = 64 * 1024
)

// readControlMessageCompat reads either a length-prefixed control message
// (4-byte big-endian header, first byte 0x00 for sizes <= 64KB-4) or a raw
// protobuf/JSON control message (for backwards compatibility with tests).
func readControlMessageCompat(ctx context.Context, stream *tunnel.Stream) (*proto.ControlMessage, error) {
	buf := make([]byte, maxControlMessageRead)
	n, err := stream.ReadContext(ctx, buf)
	if err != nil {
		return nil, err
	}
	if n > 0 && buf[0] == 0 {
		for n < 4 {
			rn, rErr := stream.ReadContext(ctx, buf[n:4])
			n += rn
			if rErr != nil {
				return nil, rErr
			}
		}
		length := binary.BigEndian.Uint32(buf[:4])
		if length == 0 || length > maxControlMessageRead-4 {
			return nil, fmt.Errorf("invalid control message length: %d", length)
		}
		total := 4 + int(length)
		for n < total {
			rn, rErr := stream.ReadContext(ctx, buf[n:total])
			n += rn
			if rErr != nil {
				return nil, rErr
			}
		}
		return proto.DecodeControlMessage(buf[4:total])
	}
	return proto.DecodeControlMessage(buf[:n])
}

// handleClientStream handles a single stream from a client.
func (s *Server) handleClientStream(client *ClientSession, stream *tunnel.Stream) {
	defer stream.Close()

	ctx, cancel := context.WithTimeout(s.serverCtx(), controlReadTimeout)
	defer cancel()

	if deadlineErr := stream.SetReadDeadline(time.Now().Add(controlReadTimeout)); deadlineErr != nil {
		log.Error().Err(deadlineErr).Str("client", client.ID).Msg("Set control stream read deadline failed")
		return
	}

	msg, err := readControlMessageCompat(ctx, stream)
	if err != nil {
		log.Error().Err(err).Str("client", client.ID).Msg("Read/decode control message failed")
		return
	}

	// Handle message.
	switch msg.Type {
	case proto.MessageTypeRegisterRequest, proto.MessageTypeVisitorRegister:
		if !validVisitorRegistration(s.config, msg.Type, msg.RegisterRequest) {
			writeRegisterError(stream, "invalid visitor registration or insecure listener")
			return
		}
		s.handleRegister(client, stream, msg.RegisterRequest)
	case proto.MessageTypePingRequest:
		s.handlePing(client, stream, msg.PingRequest)
	case proto.MessageTypeStatsRequest:
		s.handleStats(client, stream, msg.StatsRequest)
	case proto.MessageTypeCloseRequest:
		s.handleClose(client, stream, msg.CloseRequest)
	case proto.MessageTypeP2POfferRequest:
		s.broker.HandleOffer(client, stream, msg.P2POfferRequest)
	case proto.MessageTypeP2PResult:
		s.broker.HandleResult(client, msg.P2PResult)
	default:
		log.Warn().
			Int("type", int(msg.Type)).
			Str("client", client.ID).
			Msg("Unknown control message type")
	}
}

// requireWritePermission enforces RBAC on tunnel-mutating control
// messages. Role/permission checks previously only ran at the connection
// handshake (PermissionConnect) — once connected, a RoleViewer token could
// still register or close tunnels and claim subdomains, because
// handleRegister/handleClose never consulted auth.HasPermission at all.
// When authentication is disabled, client.Role is always empty and every
// operation is allowed, matching the no-auth behavior elsewhere.
func (s *Server) requireWritePermission(client *ClientSession) bool {
	if !s.config.RequireAuth {
		return true
	}
	return auth.HasPermission(&auth.Claims{Role: client.Role}, auth.PermissionWrite)
}

// rejectInsufficientPermission logs and audits an RBAC rejection, shared by
// handleRegister and handleClose.
func (s *Server) rejectInsufficientPermission(client *ClientSession, action string) {
	log.Warn().
		Str("client", client.ID).
		Str("role", string(client.Role)).
		Str("action", action).
		Msg("Rejected: role lacks write permission")
	if s.auditLogger != nil {
		s.auditLogger.LogAuthFailure(client.remoteAddr(), fmt.Sprintf("role %s lacks write permission for %s", client.Role, action))
	}
}

// writeRegisterError encodes and writes a failure RegisterResponse to stream.
func writeRegisterError(stream *tunnel.Stream, reason string) {
	resp := proto.NewRegisterResponse(false, reason, "", "", 0)
	data, err := resp.Encode()
	if err != nil {
		log.Error().Err(err).Msg("Failed to encode register response")
		return
	}
	if _, err := stream.Write(data); err != nil {
		log.Error().Err(err).Msg("Failed to write register response")
	}
}

// handleRegister handles a tunnel registration request.
//
//nolint:gocyclo // registration coordinates TLS, TCP, routing and audit in one flow
func (s *Server) handleRegister(client *ClientSession, stream *tunnel.Stream, req *proto.RegisterRequest) {
	// RoleViewer (and any other role without PermissionWrite) must not
	// be able to register tunnels or claim subdomains — RBAC must be
	// re-checked here, not just once at the PermissionConnect stage of the handshake.
	if !s.requireWritePermission(client) {
		s.rejectInsufficientPermission(client, "register tunnel")
		writeRegisterError(stream, "insufficient permissions: role lacks write access")
		return
	}

	if req.Protocol == proto.ProtocolHTTPS && !slices.Contains(req.Capabilities, proto.VerifiedHTTPS) {
		writeRegisterError(stream, "upgrade the tunnel client for verified local HTTPS and WSS")
		return
	}

	// Check per-client tunnel limit.
	if s.config.MaxTunnelsPerClient > 0 {
		client.mu.Lock()
		tunnelCount := len(client.Tunnels)
		client.mu.Unlock()
		if tunnelCount >= s.config.MaxTunnelsPerClient {
			log.Warn().
				Str("client", client.ID).
				Int("max_tunnels", s.config.MaxTunnelsPerClient).
				Int("current", tunnelCount).
				Msg("Tunnel registration rejected: per-client limit reached")
			writeRegisterError(stream, "per-client tunnel limit reached")
			return
		}
	}

	tunnelID := generateID()

	// Determine the subdomain for THIS tunnel. Each RegisterRequest may ask
	// for its own subdomain (multi-tunnel mode); when omitted, fall back to
	// the connection-level subdomain assigned at auth time (legacy
	// single-tunnel behavior).
	subdomain := req.Subdomain
	switch {
	case subdomain == "":
		subdomain = client.Subdomain
	case !isValidSubdomainLabel(subdomain):
		log.Warn().Str("client", client.ID).Msg("Tunnel registration rejected: invalid subdomain")
		writeRegisterError(stream, "invalid subdomain")
		return
	case s.isReservedSubdomain(subdomain, client.Role):
		log.Warn().Str("client", client.ID).Str("subdomain", subdomain).Msg("Tunnel registration rejected: reserved subdomain")
		writeRegisterError(stream, "subdomain is reserved")
		return
	}
	if req.Hostname != "" && !isValidHostname(req.Hostname, s.config.Domain) {
		log.Warn().Str("client", client.ID).Str("hostname", req.Hostname).Msg("Tunnel registration rejected: invalid hostname")
		writeRegisterError(stream, "invalid hostname")
		return
	}
	if req.PathPrefix != "" && !isValidPathPrefix(req.PathPrefix) {
		log.Warn().Str("client", client.ID).Str("path_prefix", req.PathPrefix).Msg("Tunnel registration rejected: invalid path prefix")
		writeRegisterError(stream, "invalid path prefix")
		return
	}

	// Determine public URL: prefer a custom hostname when the tunnel
	// requested one, otherwise fall back to the subdomain-based URL.
	scheme := schemeHTTP
	if s.config.TLSEnabled {
		scheme = "https"
	}
	publicURL := fmt.Sprintf("%s://%s.%s", scheme, subdomain, s.config.Domain)
	if req.Hostname != "" {
		publicURL = fmt.Sprintf("%s://%s", scheme, req.Hostname)
	}

	if req.VisitorDigest != nil || slices.Contains(req.Capabilities, proto.ExplicitRoutes) {
		client.mu.Lock()
		client.strictRoutes = true
		client.mu.Unlock()
	}
	// Register this tunnel's routing keys — subdomain (if it differs from
	// the connection's default, which is already routed at auth time),
	// custom hostname, and path prefix — in both the local Router and, if
	// clustered, the shared state store.
	extraSubdomain := ""
	if subdomain != "" && subdomain != client.Subdomain {
		extraSubdomain = subdomain
	}
	if failMsg := s.registry.RegisterTunnel(client, tunnelID, extraSubdomain, req.Hostname, req.PathPrefix); failMsg != "" {
		log.Warn().Str("client", client.ID).Str("tunnel_id", tunnelID).Msg("Tunnel registration rejected: " + failMsg)
		writeRegisterError(stream, failMsg)
		return
	}

	// Allocate TCP port for TCP tunnels.
	var tcpPort uint32
	if req.Protocol == proto.ProtocolTCP {
		port, ln, allocErr := s.registry.AllocatePort(s.serverCtx())
		if allocErr != nil {
			log.Error().Err(allocErr).Msg("Failed to allocate TCP port")
			s.registry.UnregisterTunnel(client, tunnelID, extraSubdomain, req.Hostname, req.PathPrefix)
			writeRegisterError(stream, fmt.Sprintf("failed to allocate TCP port: %v", allocErr))
			return
		}
		tcpPort = uint32(port) // #nosec G115 -- port from allocator is always in valid range (1024-65535)
		// Start TCP listener for this tunnel.
		go s.proxy.ServeTCPTunnel(ln, client, tunnelID)
	}

	tunnelInfo := &TunnelInfo{
		visitorDigest: req.VisitorDigest,
		streamingHTTP: slices.Contains(req.Capabilities, proto.HTTPStreaming),
		ID:            tunnelID,
		LocalPort:     req.LocalPort,
		Protocol:      req.Protocol,
		PublicURL:     publicURL,
		TCPPort:       tcpPort,
		CreatedAt:     time.Now(),
		Subdomain:     subdomain,
		Hostname:      req.Hostname,
		PathPrefix:    req.PathPrefix,
	}

	client.mu.Lock()
	client.Tunnels = append(client.Tunnels, tunnelInfo)
	client.mu.Unlock()

	atomic.AddUint64(&s.stats.ActiveTunnels, 1)
	if s.metrics != nil {
		s.metrics.ActiveTunnels.Inc()
	}

	// Send response.
	resp := proto.NewRegisterResponse(true, "", tunnelID, publicURL, tcpPort)
	data, err := resp.Encode()
	if err != nil {
		log.Error().Err(err).Msg("Failed to encode register response")
		return
	}
	if _, err := stream.Write(data); err != nil {
		log.Error().Err(err).Msg("Failed to write register response")
		return
	}

	log.Info().
		Str("tunnel_id", tunnelID).
		Str("public_url", publicURL).
		Uint32("local_port", req.LocalPort).
		Uint32("tcp_port", tcpPort).
		Msg("Tunnel registered")

	if s.auditLogger != nil {
		s.auditLogger.LogTunnelCreated(client.ID, tunnelID, req.Protocol.String(), publicURL)
	}
}

// handlePing handles a ping request.
func (s *Server) handlePing(client *ClientSession, stream *tunnel.Stream, req *proto.PingRequest) {
	client.mu.Lock()
	client.LastSeen = time.Now()
	client.mu.Unlock()

	resp := proto.NewPingResponse(req.PingID)
	data, err := resp.Encode()
	if err != nil {
		log.Error().Err(err).Msg("Failed to encode ping response")
		return
	}
	if _, err := stream.Write(data); err != nil {
		log.Error().Err(err).Msg("Failed to write ping response")
	}
}

// handleStats handles a stats request from a client.
// It returns the client's session statistics including active tunnels,
// byte counters, and uptime.
func (s *Server) handleStats(client *ClientSession, stream *tunnel.Stream, _ *proto.StatsRequest) {
	client.mu.Lock()
	tunnelCount := uint32(len(client.Tunnels)) // #nosec G115 -- len() is always non-negative and small.
	createdAt := client.CreatedAt
	client.mu.Unlock()

	bytesIn := atomic.LoadUint64(&client.BytesIn)
	bytesOut := atomic.LoadUint64(&client.BytesOut)
	requestsHandled := atomic.LoadUint64(&client.Requests)
	uptimeSeconds := uint64(time.Since(createdAt).Seconds())

	resp := proto.NewStatsResponse(
		tunnelCount,
		0, // ActiveConnections — not tracked per-client yet.
		bytesOut,
		bytesIn,
		requestsHandled,
		uptimeSeconds,
	)
	data, err := resp.Encode()
	if err != nil {
		log.Error().Err(err).Str("client", client.ID).Msg("Failed to encode stats response")
		return
	}
	if _, err := stream.Write(data); err != nil {
		log.Error().Err(err).Str("client", client.ID).Msg("Failed to write stats response")
	}
}

// handleClose handles a close request from a client.
// It finds the specified tunnel, cleans up its routes and TCP port,
// removes it from the client session, and returns a CloseResponse.
func (s *Server) handleClose(client *ClientSession, stream *tunnel.Stream, req *proto.CloseRequest) {
	// Closing/deleting a tunnel is a write operation just like
	// registering one — enforce the same RBAC gate.
	if !s.requireWritePermission(client) {
		s.rejectInsufficientPermission(client, "close tunnel")
		writeCloseResponse(stream, client.ID, false)
		return
	}

	if req == nil || req.TunnelID == "" {
		log.Warn().Str("client", client.ID).Msg("Close request with empty tunnel ID")
		writeCloseResponse(stream, client.ID, false)
		return
	}

	log.Info().
		Str("client", client.ID).
		Str("tunnel_id", req.TunnelID).
		Str("reason", req.Reason).
		Msg("Close request received")

	removed := removeTunnelFromClient(client, req.TunnelID)
	if removed == nil {
		log.Warn().
			Str("client", client.ID).
			Str("tunnel_id", req.TunnelID).
			Msg("Tunnel not found for close request")
		writeCloseResponse(stream, client.ID, false)
		return
	}

	s.releaseTunnelResources(client, removed)

	log.Info().
		Str("client", client.ID).
		Str("tunnel_id", req.TunnelID).
		Str("public_url", removed.PublicURL).
		Msg("Tunnel closed successfully")

	if s.auditLogger != nil {
		s.auditLogger.LogTunnelClosed(client.ID, removed.ID, removed.Protocol.String(), req.Reason)
	}

	writeCloseResponse(stream, client.ID, true)
}

// writeCloseResponse encodes and writes a CloseResponse, logging any
// encode/write failure instead of propagating it (the client will simply
// time out waiting for a response it never receives).
func writeCloseResponse(stream *tunnel.Stream, clientID string, success bool) {
	resp := proto.NewCloseResponse(success)
	data, err := resp.Encode()
	if err != nil {
		log.Error().Err(err).Str("client", clientID).Msg("Failed to encode close response")
		return
	}
	if _, err := stream.Write(data); err != nil {
		log.Error().Err(err).Str("client", clientID).Msg("Failed to write close response")
	}
}

// removeTunnelFromClient finds and removes the tunnel with the given ID from
// client.Tunnels, returning the removed TunnelInfo or nil if not found.
func removeTunnelFromClient(client *ClientSession, tunnelID string) *TunnelInfo {
	client.mu.Lock()
	defer client.mu.Unlock()

	for i, t := range client.Tunnels {
		if t.ID == tunnelID {
			removed := t
			// Remove from slice by swapping with the last element.
			client.Tunnels[i] = client.Tunnels[len(client.Tunnels)-1]
			client.Tunnels = client.Tunnels[:len(client.Tunnels)-1]
			return removed
		}
	}
	return nil
}

// releaseTunnelResources releases the TCP port and unregisters the routes
// owned by a closed tunnel (via TunnelRegistry), and updates tunnel
// metrics. The connection-level default subdomain is left registered
// until full disconnect (removeClient), matching legacy single-tunnel
// behavior.
func (s *Server) releaseTunnelResources(client *ClientSession, removed *TunnelInfo) {
	if pool, ok := client.httpPool.LoadAndDelete(removed.ID); ok {
		client.drainHTTPPoolChannel(pool.(chan *pooledHTTPStream))
	}
	s.registry.ReleaseTunnel(client, removed)

	atomic.AddUint64(&s.stats.ActiveTunnels, ^uint64(0))
	if s.metrics != nil {
		s.metrics.ActiveTunnels.Dec()
		s.metrics.TunnelDurationSeconds.Observe(time.Since(removed.CreatedAt).Seconds())
	}
}

// serveHTTP serves HTTP requests on the already-constructed s.httpServer
// (built synchronously in Start, before this goroutine is spawned, so
// Shutdown never races on s.httpServer being nil-vs-assigned).
func (s *Server) serveHTTP() {
	defer s.closeWg.Done()

	if err := s.httpServer.Serve(s.httpListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error().Err(err).Msg("HTTP server error")
	}
}

// serveAdmin serves the admin API on the already-constructed s.adminServer.
func (s *Server) serveAdmin() {
	defer s.closeWg.Done()

	if err := s.adminServer.Serve(s.adminListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error().Err(err).Msg("Admin server error")
	}
}

// serveACMEChallenge serves ACME HTTP-01 challenges on the already-constructed
// s.challengeServer so Shutdown can close it cleanly without deadlocking.
func (s *Server) serveACMEChallenge() {
	defer s.closeWg.Done()

	if err := s.challengeServer.Serve(s.challengeListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error().Err(err).Msg("ACME challenge server error")
	}
}

// revokedTokenCleanupInterval controls how often runRevokedTokenCleanup
// sweeps expired entries from the token revocation blacklist.
const revokedTokenCleanupInterval = 10 * time.Minute

// runRevokedTokenCleanup periodically calls Auth.CleanupRevokedTokens()
// until the server shuts down.
func (s *Server) runRevokedTokenCleanup() {
	defer s.closeWg.Done()

	ticker := time.NewTicker(revokedTokenCleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.closeCh:
			return
		case <-ticker.C:
			if n := s.authenticator.CleanupRevokedTokens(); n > 0 {
				log.Debug().Int("cleaned", n).Msg("Cleaned up expired revoked-token entries")
			}
		}
	}
}

// auditRetentionSweepInterval controls how often runAuditRetention checks
// for audit events past the configured retention window.
const auditRetentionSweepInterval = 1 * time.Hour

// runAuditRetention periodically deletes audit events older than
// Config.AuditRetentionDays until the server shuts down. It runs once
// immediately on startup (so a server that's rarely restarted doesn't wait
// a full sweep interval before its first cleanup) and then on every tick.
func (s *Server) runAuditRetention() {
	defer s.closeWg.Done()

	sweep := func() {
		store := s.auditLogger.Store()
		if store == nil {
			return
		}
		cutoff := time.Now().AddDate(0, 0, -s.config.AuditRetentionDays)
		n, err := store.DeleteOlderThan(cutoff)
		if err != nil {
			log.Warn().Err(err).Msg("Audit retention sweep failed")
			return
		}
		if n > 0 {
			log.Info().Int64("deleted", n).Int("retention_days", s.config.AuditRetentionDays).
				Msg("Audit retention: purged expired events")
		}
	}

	sweep()

	ticker := time.NewTicker(auditRetentionSweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.closeCh:
			return
		case <-ticker.C:
			sweep()
		}
	}
}

// removeClient removes a client from the server: drains its pooled HTTP
// streams, delegates route/directory/TCP-port cleanup to TunnelRegistry,
// snapshots and clears client.Tunnels under lock, updates client/tunnel
// stats and metrics, and closes the mux.
func (s *Server) removeClient(client *ClientSession) {
	client.drainHTTPPool()
	s.registry.RemoveClient(client)

	client.mu.Lock()
	tunnels := make([]*TunnelInfo, len(client.Tunnels))
	copy(tunnels, client.Tunnels)
	client.Tunnels = nil
	client.mu.Unlock()

	atomic.AddUint64(&s.stats.ActiveClients, ^uint64(0)) // Decrement.
	if len(tunnels) > 0 {
		atomic.AddUint64(&s.stats.ActiveTunnels, ^uint64(len(tunnels)-1))
	}
	if s.metrics != nil {
		s.metrics.ActiveClients.Dec()
		for _, t := range tunnels {
			s.metrics.ActiveTunnels.Dec()
			s.metrics.TunnelDurationSeconds.Observe(time.Since(t.CreatedAt).Seconds())
		}
	}

	_ = client.Mux.Close()
}

// getStats returns server statistics.
func (s *Server) getStats() Stats {
	return Stats{
		ActiveClients: atomic.LoadUint64(&s.stats.ActiveClients),
		TotalClients:  atomic.LoadUint64(&s.stats.TotalClients),
		ActiveTunnels: atomic.LoadUint64(&s.stats.ActiveTunnels),
		BytesIn:       atomic.LoadUint64(&s.stats.BytesIn),
		BytesOut:      atomic.LoadUint64(&s.stats.BytesOut),
		Requests:      atomic.LoadUint64(&s.stats.Requests),
		StartTime:     s.stats.StartTime,
	}
}

// isClosed returns whether the server is closed.
func (s *Server) isClosed() bool {
	return atomic.LoadUint32(&s.closed) == 1
}

// Helper functions.

func generateID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func generateSubdomain() string {
	return generateID()
}

// maxSubdomainGenerationAttempts bounds the retry loop in
// generateUniqueSubdomain. generateSubdomain's 64-bit random space makes a
// collision vanishingly unlikely; this only guards against a legitimate
// client being rejected outright on the rare occasion one does happen.
const maxSubdomainGenerationAttempts = 5

// generateUniqueSubdomain generates a random subdomain that isn't already
// claimed in this node's local router, retrying up to
// maxSubdomainGenerationAttempts times on collision (R80-06). This is a
// best-effort local pre-check, not a substitute for registerClientRoute's
// authoritative (and cluster-aware) conflict check: it only avoids the
// self-inflicted case where an auto-assigned subdomain collides with
// another connection on the same node, which registerClientRoute would
// otherwise reject the new client for outright.
func (s *Server) generateUniqueSubdomain() string {
	return s.generateUniqueSubdomainWith(generateSubdomain)
}

// generateUniqueSubdomainWith is generateUniqueSubdomain with the random
// generator injected, so tests can force a deterministic collision
// sequence without depending on crypto/rand output.
func (s *Server) generateUniqueSubdomainWith(gen func() string) string {
	candidate := gen()
	for i := 1; i < maxSubdomainGenerationAttempts && s.registry.router.LookupSubdomain(candidate) != nil; i++ {
		candidate = gen()
	}
	return candidate
}

// maxSubdomainLabelLen is the RFC 1035 DNS label length limit.
const maxSubdomainLabelLen = 63

// isValidSubdomainLabel reports whether s is a syntactically valid DNS
// label usable as a subdomain: 1–63 characters, letters, digits and
// hyphens only, not starting or ending with a hyphen. Client-supplied
// subdomains are validated against this before being routed or stored, so a
// malformed value cannot produce a bogus Host route, corrupt a state-store
// key, or smuggle control characters (newlines, path separators, "..")
// into logs. Case is accepted here since the router lowercases subdomains
// on registration and lookup.
func isValidSubdomainLabel(s string) bool {
	if len(s) == 0 || len(s) > maxSubdomainLabelLen {
		return false
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '-':
		default:
			return false
		}
	}
	return true
}

// maxHostnameLen is the RFC 1035 fully-qualified domain name length limit,
// excluding an optional trailing dot (which Wormhole does not accept in
// client-supplied route hostnames).
const maxHostnameLen = 253

// isValidHostname reports whether s is safe to use as a custom hostname
// route for the server's baseDomain. It rejects ports, wildcards, empty
// labels, trailing dots and control characters before the value reaches
// router/state-store keys.
//
// It also rejects any hostname equal to, or a subdomain of, baseDomain.
// Router.Route matches the custom-hostname table before the subdomain
// table, so a hostname route inside the base domain would completely
// bypass RegisterSubdomain's ownership check and isReservedSubdomain's
// reserved-word protection — letting any client hijack another tenant's
// "<label>.<baseDomain>" traffic (or a reserved name like
// "admin.<baseDomain>") just by registering it as a custom hostname
// instead of a subdomain.
func isValidHostname(s, baseDomain string) bool {
	if len(s) == 0 || len(s) > maxHostnameLen || strings.HasSuffix(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !isValidSubdomainLabel(label) {
			return false
		}
	}
	if baseDomain != "" {
		lower := strings.ToLower(s)
		domain := strings.ToLower(baseDomain)
		if lower == domain || strings.HasSuffix(lower, "."+domain) {
			return false
		}
	}
	return true
}

const maxPathPrefixLen = 1024

// isValidPathPrefix reports whether s is a safe path-prefix route. It
// accepts ordinary URL path prefixes and rejects traversal, URL components
// that belong outside the path, and control characters.
func isValidPathPrefix(s string) bool {
	if len(s) == 0 || len(s) > maxPathPrefixLen || s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
		switch c {
		case '\\', '?', '#':
			return false
		}
	}
	for _, part := range strings.Split(s, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// isReservedSubdomain reports whether subdomain is blocked for role by
// Config.ReservedSubdomains — e.g. "admin"/"api"/"www" staying available
// for the operator's own use regardless of which team's client registers
// first. Only enforced when RequireAuth is on (role is otherwise always
// "" and meaningless); auth.RoleAdmin always bypasses this reserved-word
// carve-out.
func (s *Server) isReservedSubdomain(subdomain string, role auth.Role) bool {
	if !s.config.RequireAuth || role == auth.RoleAdmin {
		return false
	}
	for _, reserved := range s.config.ReservedSubdomains {
		if strings.EqualFold(reserved, subdomain) {
			return true
		}
	}
	return false
}

// extractIP extracts the IP address from a remote address string.
// It handles both IPv4 (host:port) and IPv6 ([host]:port) formats.
func extractIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		// Couldn't parse, return as-is (might be IP without port).
		return remoteAddr
	}
	return host
}

// initStateStore creates the appropriate StateStore based on config.
// Returns nil (single-node) when no cluster backend is configured.
func initStateStore(config Config) StateStore {
	switch config.ClusterStateBackend {
	case ClusterBackendRedis:
		if config.ClusterRedisAddr == "" {
			log.Fatal().Msg("Cluster: ClusterRedisAddr must be set when using redis state backend")
		}
		// Cross-node routing rewrites requests to a peer's ClusterNodeAddr;
		// without it, routes this node registers are unreachable from other
		// nodes, so clustering silently half-works. Fail fast instead.
		if config.ClusterNodeAddr == "" {
			log.Fatal().Msg("Cluster: ClusterNodeAddr must be set when using redis state backend (peers use it to reach this node)")
		}
		// Node-to-node proxied requests are only authenticated when a
		// shared ClusterSecret is configured. Running a multi-node cluster
		// without one means any caller that can reach a node's
		// ClusterNodeAddr can impersonate a peer hop, so fail closed.
		if config.ClusterSecret == "" {
			log.Fatal().Msg("Cluster: ClusterSecret must be set when using redis state backend")
		}
		store, err := NewRedisStateStore(RedisStateStoreConfig{
			Addr:     config.ClusterRedisAddr,
			Password: config.ClusterRedisPassword,
			DB:       config.ClusterRedisDB,
		})
		if err != nil {
			log.Fatal().Err(err).Msg("Cluster: failed to connect to Redis state store")
		}
		log.Info().Str("addr", config.ClusterRedisAddr).Msg("Cluster: using Redis state store")
		return store
	case ClusterBackendMemory:
		log.Info().Msg("Cluster: using in-memory state store (single-node)")
		return NewMemoryStateStore()
	default:
		// No clustering — operate as a single-node server.
		return nil
	}
}

// initAuthStore creates the appropriate auth.Store based on config.Persistence.
func initAuthStore(config Config) auth.Store {
	switch config.Persistence {
	case PersistenceSQLite:
		sqliteStore, err := auth.NewSQLiteStore(auth.SQLiteStoreConfig{
			Path:      config.PersistencePath,
			CreateDir: true,
		})
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize SQLite store")
		}
		log.Info().
			Str("path", config.PersistencePath).
			Msg("Using SQLite persistence for auth data")
		return sqliteStore
	case PersistenceRedis:
		// Default to the cluster Redis connection when a dedicated
		// one isn't configured, so enabling clustering with a Redis
		// backend and shared revocation only requires one Redis address
		// in the common case of using a single instance for both.
		addr, password, db := config.AuthRedisAddr, config.AuthRedisPassword, config.AuthRedisDB
		if addr == "" {
			addr, password, db = config.ClusterRedisAddr, config.ClusterRedisPassword, config.ClusterRedisDB
		}
		if addr == "" {
			log.Fatal().Msg("Auth: --persistence redis requires --auth-redis-addr or --cluster-redis-addr")
		}
		redisStore, err := auth.NewRedisStore(auth.RedisStoreConfig{Addr: addr, Password: password, DB: db})
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize Redis auth store")
		}
		log.Info().Str("addr", addr).Msg("Using Redis persistence for auth data (shared token revocation)")
		return redisStore
	default:
		log.Info().Msg("Using in-memory storage for auth data (no persistence)")
		return auth.NewMemoryStore()
	}
}

// initAuditStore creates the appropriate AuditStore based on config.
func initAuditStore(config Config) auth.AuditStore {
	switch config.AuditPersistence {
	case PersistenceSQLite:
		store, err := auth.NewSQLiteAuditStore(auth.SQLiteAuditStoreConfig{
			Path:      config.AuditPath,
			CreateDir: true,
		})
		if err != nil {
			log.Fatal().Err(err).Msg("Failed to initialize SQLite audit store")
		}
		log.Info().Str("path", config.AuditPath).Msg("Using SQLite persistence for audit logs")
		return store
	default:
		return auth.NewMemoryAuditStore(config.AuditBufferSize)
	}
}
