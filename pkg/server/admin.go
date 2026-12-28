package server

import (
	"crypto/subtle"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lucientong/wormhole/pkg/auth"
	"github.com/lucientong/wormhole/pkg/version"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog/log"
)

// fieldProtocol is the shared field/column name for a tunnel's protocol in
// admin API JSON responses and audit CSV exports (kept in sync with the
// `json:"protocol"` struct tag on TunnelJSON, which — being a struct tag —
// cannot itself reference a constant).
const fieldProtocol = "protocol"

// Common admin API error messages, shared across handlers.
const (
	errMsgMethodNotAllowed   = "method not allowed"
	errMsgInvalidRequestBody = "invalid request body"
	errMsgAuthNotEnabled     = "authentication is not enabled"
)

// fieldMessage is the JSON response key used for human-readable success
// messages returned by several admin API handlers.
const fieldMessage = "message"

// AdminAPI provides the RESTful management API.
type AdminAPI struct {
	server *Server
}

// NewAdminAPI creates a new admin API handler.
func NewAdminAPI(server *Server) *AdminAPI {
	return &AdminAPI{server: server}
}

// Handler returns the http.Handler for the admin API.
func (a *AdminAPI) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/health", a.handleHealth)
	mux.HandleFunc("/stats", a.requireAdminAuth(a.handleStats))
	mux.HandleFunc("/clients", a.requireAdminAuth(a.handleClients))
	mux.HandleFunc("/tunnels", a.requireAdminAuth(a.handleTunnels))
	mux.HandleFunc("/ratelimit", a.requireAdminAuth(a.handleRateLimit))
	mux.HandleFunc("/ratelimit/unblock", a.requireAdminAuth(a.handleUnblockIP))
	mux.HandleFunc("/teams", a.requireAdminAuth(a.handleTeams))
	mux.HandleFunc("/teams/", a.requireAdminAuth(a.handleTeamByName))
	mux.HandleFunc("/tokens/generate", a.requireAdminAuth(a.handleGenerateToken))
	mux.HandleFunc("/tokens/revoke", a.requireAdminAuth(a.handleRevokeToken))
	mux.HandleFunc("/tokens/revoke-team", a.requireAdminAuth(a.handleRevokeTeamTokens))
	mux.HandleFunc("/tokens/refresh", a.requireAdminAuth(a.handleRefreshToken))

	// Audit log endpoints.
	mux.HandleFunc("/audit", a.requireAdminAuth(a.handleAudit))
	mux.HandleFunc("/audit/export", a.requireAdminAuth(a.handleAuditExport))

	// Expose Prometheus metrics endpoint. Metrics can leak operational
	// details (client counts, throughput, team/tunnel activity patterns),
	// so it goes through the same requireAdminAuth gate as every other
	// admin endpoint — Bearer token when --admin-token is set, loopback-only
	// otherwise. Configure Prometheus's scrape config with `bearer_token`
	// (or run the scraper on the same host) to keep working after enabling
	// --admin-token.
	if a.server.metrics != nil {
		mux.Handle("/metrics", a.requireAdminAuth(promhttp.HandlerFor(
			a.server.metrics.Registry(),
			promhttp.HandlerOpts{
				EnableOpenMetrics: true,
			},
		).ServeHTTP))
	}

	// Wrap with request body size limiter to mitigate DoS via large payloads.
	return a.maxBodySize(mux, 1<<20) // 1 MB.
}

// maxBodySize wraps a handler to enforce a maximum request body size.
func (a *AdminAPI) maxBodySize(next http.Handler, maxBytes int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// HealthResponse is the response for the health endpoint.
type HealthResponse struct {
	Status  string         `json:"status"`
	Version string         `json:"version,omitempty"`
	Uptime  string         `json:"uptime"`
	Cluster *ClusterHealth `json:"cluster,omitempty"`
}

// ClusterHealth reports cluster state-store connectivity. Without it,
// a Redis outage only ever showed up as scattered WARN log lines — there
// was no queryable signal an operator or monitoring system could poll to
// tell "this node can't currently reach the shared state store" apart from
// a genuine full outage. Omitted entirely on single-node deployments (no
// state store configured at all).
type ClusterHealth struct {
	NodeID            string `json:"node_id"`
	StateStoreHealthy bool   `json:"state_store_healthy"`
}

// StatsResponse is the response for the stats endpoint.
type StatsResponse struct {
	ActiveClients       uint64 `json:"active_clients"`
	TotalClients        uint64 `json:"total_clients"`
	ActiveTunnels       uint64 `json:"active_tunnels"`
	ActiveRoutes        int    `json:"active_routes"`
	Requests            uint64 `json:"requests"`
	BytesIn             uint64 `json:"bytes_in"`
	BytesOut            uint64 `json:"bytes_out"`
	UptimeSeconds       int64  `json:"uptime_seconds"`
	AllocatedPorts      int    `json:"allocated_ports"`
	MaxClients          int    `json:"max_clients"`
	MaxTunnelsPerClient int    `json:"max_tunnels_per_client"`
	// AuditStoreErrors counts failed AuditStore.Store persistence attempts;
	// non-zero and growing means audit events are being lost from
	// persistent storage (they still reach the JSON-line writer, if any).
	// Omitted when audit logging is disabled.
	AuditStoreErrors *uint64 `json:"audit_store_errors,omitempty"`
}

// ClientInfo is the per-client info returned by the API.
type ClientInfo struct {
	ID         string       `json:"id"`
	Subdomain  string       `json:"subdomain"`
	RemoteAddr string       `json:"remote_addr"`
	CreatedAt  time.Time    `json:"created_at"`
	LastSeen   time.Time    `json:"last_seen"`
	BytesIn    uint64       `json:"bytes_in"`
	BytesOut   uint64       `json:"bytes_out"`
	Tunnels    []TunnelJSON `json:"tunnels"`
}

// TunnelJSON is the JSON representation of a tunnel.
type TunnelJSON struct {
	ID        string `json:"id"`
	LocalPort uint32 `json:"local_port"`
	Protocol  string `json:"protocol"`
	PublicURL string `json:"public_url"`
	TCPPort   uint32 `json:"tcp_port,omitempty"`
	CreatedAt string `json:"created_at"`
}

// handleHealth returns the server health status.
func (a *AdminAPI) handleHealth(w http.ResponseWriter, _ *http.Request) {
	resp := HealthResponse{
		Status:  "healthy",
		Version: version.Short(),
		Uptime:  time.Since(a.server.stats.StartTime).Round(time.Second).String(),
	}

	// Surface cluster state-store connectivity instead of leaving
	// operators to infer a Redis outage purely from log lines.
	if configured, healthy := a.server.registry.StateStoreHealth(); configured {
		resp.Cluster = &ClusterHealth{
			NodeID:            a.server.config.ClusterNodeID,
			StateStoreHealthy: healthy,
		}
		if !healthy {
			resp.Status = "degraded"
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleStats returns aggregated server statistics.
func (a *AdminAPI) handleStats(w http.ResponseWriter, _ *http.Request) {
	stats := a.server.getStats()

	allocatedPorts := a.server.registry.AllocatedPorts()
	activeRoutes := a.server.registry.ActiveRoutes()

	resp := StatsResponse{
		ActiveClients:       stats.ActiveClients,
		TotalClients:        stats.TotalClients,
		ActiveTunnels:       stats.ActiveTunnels,
		ActiveRoutes:        activeRoutes,
		Requests:            stats.Requests,
		BytesIn:             stats.BytesIn,
		BytesOut:            stats.BytesOut,
		UptimeSeconds:       int64(time.Since(stats.StartTime).Seconds()),
		AllocatedPorts:      allocatedPorts,
		MaxClients:          a.server.config.MaxClients,
		MaxTunnelsPerClient: a.server.config.MaxTunnelsPerClient,
	}
	if a.server.auditLogger != nil {
		errCount := a.server.auditLogger.StoreErrors()
		resp.AuditStoreErrors = &errCount
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleClients returns the list of connected clients.
func (a *AdminAPI) handleClients(w http.ResponseWriter, _ *http.Request) {
	sessions := a.server.registry.Snapshot()

	clients := make([]ClientInfo, 0, len(sessions))
	for _, client := range sessions {
		client.mu.Lock()
		tunnels := make([]TunnelJSON, 0, len(client.Tunnels))
		for _, t := range client.Tunnels {
			tunnels = append(tunnels, TunnelJSON{
				ID:        t.ID,
				LocalPort: t.LocalPort,
				Protocol:  t.Protocol.String(),
				PublicURL: t.PublicURL,
				TCPPort:   t.TCPPort,
				CreatedAt: t.CreatedAt.Format(time.RFC3339),
			})
		}
		info := ClientInfo{
			ID:        client.ID,
			Subdomain: client.Subdomain,
			CreatedAt: client.CreatedAt,
			LastSeen:  client.LastSeen,
			BytesIn:   atomic.LoadUint64(&client.BytesIn),
			BytesOut:  atomic.LoadUint64(&client.BytesOut),
			Tunnels:   tunnels,
		}
		if client.Mux != nil {
			info.RemoteAddr = client.Mux.RemoteAddr().String()
		}
		client.mu.Unlock()

		clients = append(clients, info)
	}

	writeJSON(w, http.StatusOK, clients)
}

// handleTunnels returns all active tunnels across all clients.
func (a *AdminAPI) handleTunnels(w http.ResponseWriter, _ *http.Request) {
	var tunnels []map[string]interface{}
	for _, client := range a.server.registry.Snapshot() {
		client.mu.Lock()
		for _, t := range client.Tunnels {
			tunnels = append(tunnels, map[string]interface{}{
				"id":          t.ID,
				"client_id":   client.ID,
				"subdomain":   client.Subdomain,
				"local_port":  t.LocalPort,
				fieldProtocol: t.Protocol.String(),
				"public_url":  t.PublicURL,
				"tcp_port":    t.TCPPort,
				"created_at":  t.CreatedAt.Format(time.RFC3339),
			})
		}
		client.mu.Unlock()
	}

	if tunnels == nil {
		tunnels = make([]map[string]interface{}, 0)
	}

	writeJSON(w, http.StatusOK, tunnels)
}

// writeJSON writes a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Error().Err(err).Msg("Failed to encode JSON response")
	}
}

// ErrorResponse is the standard error response for the admin API.
type ErrorResponse struct {
	Error string `json:"error"`
}

// requireAdminAuth wraps a handler with admin token authentication.
// When AdminToken is configured, it requires Bearer token in the Authorization header.
// When AdminToken is empty, it only allows requests from loopback addresses (127.0.0.1 / ::1).
func (a *AdminAPI) requireAdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		adminToken := a.server.config.AdminToken
		if adminToken == "" {
			// No admin token — only allow loopback access for safety.
			if !isLoopbackRequest(r) {
				writeJSON(w, http.StatusForbidden, ErrorResponse{
					Error: "admin API requires authentication when accessed from non-loopback address; set --admin-token or access from localhost",
				})
				return
			}
			next(w, r)
			return
		}

		// Check Authorization header: "Bearer <token>".
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			writeJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "missing authorization header"})
			return
		}

		const bearerPrefix = "Bearer "
		if !strings.HasPrefix(authHeader, bearerPrefix) {
			writeJSON(w, http.StatusUnauthorized, ErrorResponse{Error: "invalid authorization format, expected: Bearer <token>"})
			return
		}

		token := strings.TrimPrefix(authHeader, bearerPrefix)
		if subtle.ConstantTimeCompare([]byte(token), []byte(adminToken)) != 1 {
			writeJSON(w, http.StatusForbidden, ErrorResponse{Error: "invalid admin token"})
			return
		}

		next(w, r)
	}
}

// isLoopbackRequest checks whether the request originates from a loopback address.
func isLoopbackRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		// Cannot parse, be conservative.
		return false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// RateLimitResponse is the response for the rate limit status endpoint.
type RateLimitResponse struct {
	Enabled    bool     `json:"enabled"`
	TrackedIPs int      `json:"tracked_ips"`
	BlockedIPs []string `json:"blocked_ips"`
}

// handleRateLimit returns the current rate limit status.
func (a *AdminAPI) handleRateLimit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
		return
	}

	rl := a.server.rateLimiter
	if rl == nil {
		writeJSON(w, http.StatusOK, RateLimitResponse{
			Enabled:    false,
			TrackedIPs: 0,
			BlockedIPs: []string{},
		})
		return
	}

	stats := rl.Stats()
	blocked := rl.GetBlockedIPs()
	if blocked == nil {
		blocked = []string{}
	}

	writeJSON(w, http.StatusOK, RateLimitResponse{
		Enabled:    true,
		TrackedIPs: stats.TrackedIPs,
		BlockedIPs: blocked,
	})
}

// UnblockRequest is the request body for unblocking an IP.
type UnblockRequest struct {
	IP string `json:"ip"`
}

// handleUnblockIP unblocks a specific IP address.
func (a *AdminAPI) handleUnblockIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
		return
	}

	rl := a.server.rateLimiter
	if rl == nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "rate limiting is not enabled"})
		return
	}

	var req UnblockRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgInvalidRequestBody})
		return
	}

	if req.IP == "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "ip is required"})
		return
	}

	rl.Unblock(req.IP)

	log.Info().Str("ip", req.IP).Msg("IP unblocked via admin API")

	if a.server.auditLogger != nil {
		a.server.auditLogger.LogIPUnblocked(req.IP, true)
	}

	writeJSON(w, http.StatusOK, map[string]string{
		fieldMessage: "IP unblocked successfully",
		"ip":         req.IP,
	})
}

// TeamResponse is the response for team endpoints.
type TeamResponse struct {
	Name           string `json:"name"`
	CreatedAt      string `json:"created_at"`
	Tokens         int    `json:"tokens"`
	RevokedVersion int64  `json:"revoked_version"`
}

// CreateTeamRequest is the request body for creating a team.
type CreateTeamRequest struct {
	Name string `json:"name"`
}

// handleTeams handles GET /teams (list) and POST /teams (create).
func (a *AdminAPI) handleTeams(w http.ResponseWriter, r *http.Request) {
	if a.server.authenticator == nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgAuthNotEnabled})
		return
	}

	switch r.Method {
	case http.MethodGet:
		teams := a.server.authenticator.ListTeams()
		response := make([]TeamResponse, 0, len(teams))
		for _, t := range teams {
			response = append(response, TeamResponse{
				Name:           t.Name,
				CreatedAt:      t.CreatedAt.Format(time.RFC3339),
				Tokens:         t.Tokens,
				RevokedVersion: t.RevokedVersion,
			})
		}
		writeJSON(w, http.StatusOK, response)

	case http.MethodPost:
		var req CreateTeamRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgInvalidRequestBody})
			return
		}
		if req.Name == "" {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "name is required"})
			return
		}

		if err := a.server.authenticator.RegisterTeam(req.Name); err != nil {
			writeJSON(w, http.StatusConflict, ErrorResponse{Error: err.Error()})
			return
		}

		log.Info().Str("team", req.Name).Msg("Team created via admin API")

		writeJSON(w, http.StatusCreated, map[string]string{
			fieldMessage: "team created successfully",
			"name":       req.Name,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
	}
}

// handleTeamByName handles GET /teams/{name}.
func (a *AdminAPI) handleTeamByName(w http.ResponseWriter, r *http.Request) {
	if a.server.authenticator == nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgAuthNotEnabled})
		return
	}

	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
		return
	}

	// Extract team name from path: /teams/{name}.
	path := strings.TrimPrefix(r.URL.Path, "/teams/")
	if path == "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "team name is required"})
		return
	}

	team, err := a.server.authenticator.GetTeam(path)
	if err != nil {
		writeJSON(w, http.StatusNotFound, ErrorResponse{Error: err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, TeamResponse{
		Name:           team.Name,
		CreatedAt:      team.CreatedAt.Format(time.RFC3339),
		Tokens:         team.Tokens,
		RevokedVersion: team.RevokedVersion,
	})
}

// GenerateTokenRequest is the request body for token generation.
type GenerateTokenRequest struct {
	Team string `json:"team"`
	Role string `json:"role"`
}

// GenerateTokenResponse is the response for token generation.
type GenerateTokenResponse struct {
	Token   string `json:"token"`
	Team    string `json:"team"`
	Role    string `json:"role"`
	Expires string `json:"expires,omitempty"`
	// Warning carries a non-fatal issue that occurred while generating this
	// token — e.g. a refresh-and-revoke request where the new token
	// was issued successfully but revoking the old one failed. The token
	// itself is always valid when this response is returned.
	Warning string `json:"warning,omitempty"`
}

// handleGenerateToken handles POST /tokens/generate.
func (a *AdminAPI) handleGenerateToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
		return
	}

	if a.server.authenticator == nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgAuthNotEnabled})
		return
	}

	var req GenerateTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgInvalidRequestBody})
		return
	}

	if req.Team == "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "team is required"})
		return
	}

	// Default to member role.
	role := auth.RoleMember
	if req.Role != "" {
		switch auth.Role(req.Role) {
		case auth.RoleAdmin:
			role = auth.RoleAdmin
		case auth.RoleMember:
			role = auth.RoleMember
		case auth.RoleViewer:
			role = auth.RoleViewer
		default:
			writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "invalid role, must be: admin, member, or viewer"})
			return
		}
	}

	token, err := a.server.authenticator.GenerateTeamToken(req.Team, role)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, ErrorResponse{Error: err.Error()})
		return
	}

	// Validate to get expiry.
	claims, _ := a.server.authenticator.ValidateToken(token) //nolint:contextcheck
	expires := ""
	if claims != nil && !claims.ExpiresAt.IsZero() {
		expires = claims.ExpiresAt.Format(time.RFC3339)
	}

	log.Info().Str("team", req.Team).Str("role", string(role)).Msg("Token generated via admin API")

	if a.server.auditLogger != nil {
		a.server.auditLogger.LogTokenGenerated(req.Team, role)
	}

	writeJSON(w, http.StatusOK, GenerateTokenResponse{
		Token:   token,
		Team:    req.Team,
		Role:    string(role),
		Expires: expires,
	})
}

// RevokeTokenRequest is the request body for token revocation.
type RevokeTokenRequest struct {
	Token   string `json:"token,omitempty"`
	TokenID string `json:"token_id,omitempty"`
}

// handleRevokeToken handles POST /tokens/revoke.
func (a *AdminAPI) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
		return
	}

	if a.server.authenticator == nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgAuthNotEnabled})
		return
	}

	var req RevokeTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgInvalidRequestBody})
		return
	}

	if req.Token == "" && req.TokenID == "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "token or token_id is required"})
		return
	}

	var tokenID string

	if req.Token != "" {
		// Extract token ID before revoking (validating after revocation fails).
		if claims, _ := a.server.authenticator.ValidateToken(req.Token); claims != nil { //nolint:contextcheck
			tokenID = claims.TokenID
		}
		// Revoke by token string.
		if err := a.server.authenticator.RevokeTokenByString(req.Token); err != nil { //nolint:contextcheck
			writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: err.Error()})
			return
		}
	} else {
		// Revoke by token ID.
		if err := a.server.authenticator.RevokeToken(req.TokenID, time.Time{}); err != nil {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: err.Error()})
			return
		}
		tokenID = req.TokenID
	}

	log.Info().Str("token_id", tokenID).Msg("Token revoked via admin API")

	if a.server.auditLogger != nil {
		a.server.auditLogger.LogTokenRevoked(tokenID, "")
	}

	writeJSON(w, http.StatusOK, map[string]string{
		fieldMessage: "token revoked successfully",
		"token_id":   tokenID,
	})
}

// RevokeTeamTokensRequest is the request body for team-level token revocation.
type RevokeTeamTokensRequest struct {
	Team string `json:"team"`
}

// handleRevokeTeamTokens handles POST /tokens/revoke-team.
func (a *AdminAPI) handleRevokeTeamTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
		return
	}

	if a.server.authenticator == nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgAuthNotEnabled})
		return
	}

	var req RevokeTeamTokensRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgInvalidRequestBody})
		return
	}

	if req.Team == "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "team is required"})
		return
	}

	if err := a.server.authenticator.RevokeAllTeamTokens(req.Team); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, auth.ErrTeamNotFound) {
			status = http.StatusNotFound
		}
		writeJSON(w, status, ErrorResponse{Error: err.Error()})
		return
	}

	log.Info().Str("team", req.Team).Msg("All team tokens revoked via admin API")

	if a.server.auditLogger != nil {
		a.server.auditLogger.LogTeamTokensRevoked(req.Team)
	}

	writeJSON(w, http.StatusOK, map[string]string{
		fieldMessage: "all team tokens revoked successfully",
		"team":       req.Team,
	})
}

// ─── Audit log handlers ───────────────────────────────────────────────────────

// handleAudit handles GET /audit — queries audit events with optional filters.
//
// Query parameters:
//
//	type       - filter by event type (e.g. "tunnel_created")
//	from       - ISO-8601 start time (inclusive)
//	to         - ISO-8601 end time (inclusive)
//	team       - filter by team name
//	session_id - filter by session ID
//	ip         - filter by client IP
//	limit      - max results (default 100, max 1000)
//	offset     - pagination offset
func (a *AdminAPI) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
		return
	}

	if a.server.auditLogger == nil || a.server.auditLogger.Store() == nil {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "audit logging is not enabled; start the server with --audit",
		})
		return
	}

	q, err := parseAuditQuery(r, auditListMaxLimit, auditListDefaultLimit)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: err.Error()})
		return
	}

	events, err := a.server.auditLogger.Store().Query(q)
	if err != nil {
		log.Error().Err(err).Msg("Audit store query failed")
		writeJSON(w, http.StatusInternalServerError, ErrorResponse{Error: "query failed"})
		return
	}

	if events == nil {
		events = []auth.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, events)
}

// handleAuditExport handles GET /audit/export — exports audit events as JSON
// or CSV.  Accepts the same query parameters as /audit (with a higher
// 'limit' default/max of auditExportDefaultLimit/auditExportMaxLimit, for
// bulk export rather than interactive paging), plus:
//
//	format - "json" (default) or "csv"
func (a *AdminAPI) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
		return
	}

	if a.server.auditLogger == nil || a.server.auditLogger.Store() == nil {
		writeJSON(w, http.StatusServiceUnavailable, ErrorResponse{
			Error: "audit logging is not enabled; start the server with --audit",
		})
		return
	}

	// Export endpoints default to (and allow up to) a higher limit than
	// /audit's paginated list view, matching this handler's stated intent
	// to support bulk export: parseAuditQuery is called with its own
	// higher cap here rather than sharing /audit's conservative one, so
	// an explicit `?limit=10000` on /audit/export isn't silently
	// truncated back down.
	q, err := parseAuditQuery(r, auditExportMaxLimit, auditExportDefaultLimit)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: err.Error()})
		return
	}

	events, err := a.server.auditLogger.Store().Query(q)
	if err != nil {
		log.Error().Err(err).Msg("Audit store query failed for export")
		writeJSON(w, http.StatusInternalServerError, ErrorResponse{Error: "query failed"})
		return
	}

	format := r.URL.Query().Get("format")
	switch format {
	case "csv":
		writeAuditCSV(w, events)
	default:
		if events == nil {
			events = []auth.AuditEvent{}
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit.json"`)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(events)
	}
}

// Audit query 'limit' bounds. /audit is a paginated list view meant for
// interactive browsing, so it keeps a conservative cap; /audit/export is
// explicitly for bulk export and gets a much higher one, independent of
// /audit's own cap.
const (
	auditListDefaultLimit   = 100
	auditListMaxLimit       = 1000
	auditExportDefaultLimit = 10_000
	auditExportMaxLimit     = 100_000
)

// parseAuditQuery parses query parameters into an auth.AuditQuery.
// 'limit' is clamped to [0, maxLimit] and defaults to defaultLimit when
// unset (or explicitly 0), so callers can apply a stricter cap for
// interactive listing vs. bulk export.
func parseAuditQuery(r *http.Request, maxLimit, defaultLimit int) (auth.AuditQuery, error) {
	q := auth.AuditQuery{}
	params := r.URL.Query()

	q.Type = auth.AuditEventType(params.Get("type"))

	if s := params.Get("from"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return q, fmt.Errorf("invalid 'from' time (use RFC3339, e.g. 2026-04-01T00:00:00Z): %w", err)
		}
		q.From = t
	}

	if s := params.Get("to"); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return q, fmt.Errorf("invalid 'to' time (use RFC3339): %w", err)
		}
		q.To = t
	}

	q.TeamName = params.Get("team")
	q.SessionID = params.Get("session_id")
	q.IP = params.Get("ip")

	if s := params.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return q, fmt.Errorf("invalid 'limit' value")
		}
		if n > maxLimit {
			n = maxLimit
		}
		q.Limit = n
	}
	if q.Limit == 0 {
		q.Limit = defaultLimit
	}

	if s := params.Get("offset"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return q, fmt.Errorf("invalid 'offset' value")
		}
		q.Offset = n
	}

	return q, nil
}

// writeAuditCSV streams audit events directly to w as a CSV attachment.
func writeAuditCSV(w http.ResponseWriter, events []auth.AuditEvent) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit.csv"`)
	w.WriteHeader(http.StatusOK)

	cw := csv.NewWriter(w)

	// Header row.
	_ = cw.Write([]string{
		"timestamp", "type", "ip", "team", "role",
		"session_id", "subdomain", "tunnel_id", fieldProtocol, "error",
	})

	for _, ev := range events {
		_ = cw.Write([]string{
			ev.Timestamp.Format(time.RFC3339),
			string(ev.Type),
			ev.IP,
			ev.TeamName,
			ev.Role,
			ev.SessionID,
			ev.Subdomain,
			ev.TunnelID,
			ev.Protocol,
			ev.Error,
		})
	}
	cw.Flush()
}

// ─────────────────────────────────────────────────────────────────────────────

type RefreshTokenRequest struct {
	Token     string `json:"token"`
	RevokeOld bool   `json:"revoke_old"`
	ExtendBy  string `json:"extend_by,omitempty"`
}

// handleRefreshToken handles POST /tokens/refresh.
func (a *AdminAPI) handleRefreshToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, ErrorResponse{Error: errMsgMethodNotAllowed})
		return
	}

	if a.server.authenticator == nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgAuthNotEnabled})
		return
	}

	var req RefreshTokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: errMsgInvalidRequestBody})
		return
	}

	if req.Token == "" {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "token is required"})
		return
	}

	var newToken string
	var err error
	var revokeWarning string
	mode := "refresh"

	switch {
	case req.ExtendBy != "":
		// Extend token expiry.
		mode = "extend"
		duration, parseErr := time.ParseDuration(req.ExtendBy)
		if parseErr != nil {
			writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: "invalid extend_by duration"})
			return
		}
		newToken, err = a.server.authenticator.ExtendTokenExpiry(req.Token, duration) //nolint:contextcheck
	case req.RevokeOld:
		// Refresh and revoke old token. RefreshAndRevokeToken may
		// return a valid newToken alongside a non-nil error when the new
		// token was issued but revoking the old one failed — don't discard
		// a perfectly good token in that case, just surface the warning.
		mode = "refresh_and_revoke"
		newToken, err = a.server.authenticator.RefreshAndRevokeToken(req.Token) //nolint:contextcheck
		if err != nil && newToken != "" {
			revokeWarning = err.Error()
			err = nil
		}
	default:
		// Simple refresh.
		newToken, err = a.server.authenticator.RefreshToken(req.Token) //nolint:contextcheck
	}

	if err != nil {
		writeJSON(w, http.StatusBadRequest, ErrorResponse{Error: err.Error()})
		return
	}

	// Validate new token to get claims.
	claims, validateErr := a.server.authenticator.ValidateToken(newToken) //nolint:contextcheck
	if validateErr != nil || claims == nil {
		log.Error().Err(validateErr).Msg("Newly refreshed token failed validation")
		writeJSON(w, http.StatusInternalServerError, ErrorResponse{Error: "failed to validate refreshed token"})
		return
	}
	a.writeRefreshResult(w, req, claims, newToken, mode, revokeWarning)
}

func (a *AdminAPI) writeRefreshResult(w http.ResponseWriter, req RefreshTokenRequest, claims *auth.Claims, newToken, mode, revokeWarning string) {
	expires := ""
	if !claims.ExpiresAt.IsZero() {
		expires = claims.ExpiresAt.Format(time.RFC3339)
	}
	logEvent := log.Info().
		Str("team", claims.TeamName).
		Bool("revoke_old", req.RevokeOld)
	if revokeWarning != "" {
		logEvent = logEvent.Str("revoke_warning", revokeWarning)
	}
	logEvent.Msg("Token refreshed via admin API")

	// Record an audit trail for the refresh/extension: without this, an
	// admin-API caller could mint a renewed credential for any team
	// without leaving any record queryable via /audit.
	if a.server.auditLogger != nil {
		a.server.auditLogger.LogTokenRefreshed(claims.TeamName, claims.Role, mode)
	}

	writeJSON(w, http.StatusOK, GenerateTokenResponse{
		Token:   newToken,
		Team:    claims.TeamName,
		Role:    string(claims.Role),
		Expires: expires,
		Warning: revokeWarning,
	})
}
