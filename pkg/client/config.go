package client

import (
	"context"
	"time"

	"github.com/lucientong/wormhole/pkg/p2p"
	"github.com/lucientong/wormhole/pkg/tunnel"
)

// TunnelDef describes a single tunnel in multi-tunnel mode (config file).
type TunnelDef struct {
	// VisitorEnv names a local environment variable, never the secret itself.
	VisitorEnv string `json:"-"`

	// Name is the unique identifier for this tunnel definition.
	Name string

	// LocalPort is the local port to expose.
	LocalPort int

	// LocalHost is the local host to forward to (defaults to 127.0.0.1).
	LocalHost string

	// Protocol is the tunnel protocol: http, https, tcp, ws, grpc (default:
	// http). "udp" is not supported — see ValidateProtocolString.
	Protocol string

	// Subdomain is the requested subdomain (optional).
	Subdomain string

	// Hostname is a custom hostname for routing (optional).
	Hostname string

	// PathPrefix is a path-based routing prefix (optional).
	PathPrefix string
}

// Config holds the client configuration.
type Config struct {
	// OnReady replaces human-readable startup banners after each registration cycle.
	OnReady func([]TunnelInfo) `json:"-"`

	// ServerAddr is the server address to connect to.
	ServerAddr string

	// LocalPort is the local port to expose.
	LocalPort int

	// LocalHost is the local host to forward to.
	LocalHost string

	// Subdomain is the requested subdomain (optional).
	Subdomain string

	// Token is the authentication token (optional).
	Token string

	// InspectorPort is the port for the inspector UI (0 to disable).
	InspectorPort int

	// InspectorHost is the host the inspector UI binds to (default: 127.0.0.1).
	InspectorHost string

	// TLSEnabled enables TLS for server connection.
	TLSEnabled bool

	// TLSInsecure skips TLS certificate verification.
	TLSInsecure bool

	// TLSCACert is the path to a custom CA certificate for verifying the server.
	TLSCACert string

	// LocalCAFile sets the trust roots for local HTTPS and WSS only.
	LocalCAFile string

	// Protocol is the tunnel protocol type (e.g. "http", "tcp", "ws", "grpc").
	// Defaults to "http" if empty. "udp" is deliberately not supported:
	// the server has no UDP dataplane, so use ValidateProtocolString to
	// reject it (and any other invalid value) before it reaches here.
	Protocol string

	// Hostname is the custom hostname for routing (optional).
	Hostname string

	// PathPrefix is the path-based routing prefix (optional).
	PathPrefix string

	// MuxConfig is the multiplexer configuration.
	MuxConfig tunnel.MuxConfig

	// ReconnectInterval is the initial reconnect interval.
	ReconnectInterval time.Duration

	// MaxReconnectInterval is the maximum reconnect interval.
	MaxReconnectInterval time.Duration

	// ReconnectBackoff is the backoff multiplier for reconnection.
	ReconnectBackoff float64

	// MaxReconnectAttempts is the maximum number of reconnection attempts (0 for unlimited).
	MaxReconnectAttempts int

	// HeartbeatInterval is the interval between heartbeats.
	HeartbeatInterval time.Duration

	// HeartbeatTimeout is the timeout for heartbeat responses.
	HeartbeatTimeout time.Duration

	// P2PEnabled enables P2P direct connection attempts.
	P2PEnabled bool

	// P2PConfig is the P2P manager configuration.
	P2PConfig p2p.ManagerConfig

	// Tunnels holds additional tunnel definitions for multi-tunnel mode.
	// When non-empty, all tunnels are registered during connect.
	// The primary tunnel (LocalPort/Protocol/etc.) is still registered first
	// if LocalPort > 0; additional ones come from this slice.
	Tunnels []TunnelDef

	// CtrlPort is the port for the local control HTTP server.
	// 0 disables the control server (default).
	// The control server exposes /tunnels for `wormhole tunnels list`.
	CtrlPort int

	// CtrlHost is the host the control server binds to (default: 127.0.0.1).
	CtrlHost string

	// OnAuthFailure, if set, is invoked whenever the server rejects the
	// current Token during authenticate() (e.g. it has expired). It should
	// attempt to obtain a fresh token (typically via an OAuth2 refresh_token
	// grant) and return it with ok=true on success. The client updates
	// Config.Token and retries authentication exactly once before giving up.
	// This keeps pkg/client decoupled from any specific OIDC/OAuth2 provider
	// implementation — the CLI layer wires in the actual refresh logic.
	OnAuthFailure func(ctx context.Context) (token string, ok bool)

	// ConnectTarget switches the client into "connect" mode (`wormhole
	// connect <target-subdomain>`): instead of registering a tunnel of its
	// own, the client requests a P2P match against the peer client that
	// owns this subdomain, and once hole-punched, listens on
	// LocalHost:LocalPort so that anything dialing it is proxied directly
	// to the peer's exposed service over the P2P channel (server relay
	// bypassed entirely). Empty (the default) means normal "expose" mode.
	ConnectTarget string

	// MaxConcurrentStreams bounds the number of inbound streams this
	// client services concurrently, checked independently on each
	// transport (relay and, once negotiated, P2P): a compromised or
	// misbehaving server/peer could otherwise open unbounded streams and
	// exhaust this client's goroutines/memory. 0 means unlimited. A
	// stream received while already at the limit is closed immediately
	// rather than queued.
	MaxConcurrentStreams int
}

// DefaultConfig returns the default client configuration.
func DefaultConfig() Config {
	return Config{
		ServerAddr:           "localhost:7000",
		LocalPort:            8080,
		LocalHost:            defaultLocalHost,
		MuxConfig:            tunnel.DefaultMuxConfig(),
		ReconnectInterval:    1 * time.Second,
		MaxReconnectInterval: 60 * time.Second,
		ReconnectBackoff:     2.0,
		MaxReconnectAttempts: 0, // Unlimited
		HeartbeatInterval:    30 * time.Second,
		HeartbeatTimeout:     10 * time.Second,
		P2PEnabled:           true,
		P2PConfig:            p2p.DefaultManagerConfig(),
		MaxConcurrentStreams: 1000,
	}
}
