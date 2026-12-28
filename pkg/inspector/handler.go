package inspector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

const successField = "success"

// ReplayerFn replays a previously captured HTTP record and returns the
// upstream HTTP status code (if received) and any error encountered.
type ReplayerFn func(ctx context.Context, rec *Record) (int, error)

// Handler provides HTTP handlers for the inspector API.
type Handler struct {
	inspector  *Inspector
	hub        *WSHub
	mu         sync.RWMutex
	corsOrigin string
	replayer   ReplayerFn
}

// NewHandler creates a new handler for the inspector.
func NewHandler(inspector *Inspector) *Handler {
	h := &Handler{
		inspector:  inspector,
		hub:        NewWSHub(inspector),
		corsOrigin: "", // Default: allow only localhost origins.
	}
	h.hub.SetCheckOrigin(h.isOriginAllowed)
	return h
}

// SetCORSOrigin configures the allowed CORS origin.
// An empty value restricts to localhost only; "*" allows all origins.
func (h *Handler) SetCORSOrigin(origin string) {
	h.mu.Lock()
	h.corsOrigin = origin
	h.mu.Unlock()
}

// SetReplayer configures the callback used by POST /api/inspector/records/{id}/replay.
func (h *Handler) SetReplayer(fn func(ctx context.Context, rec *Record) (int, error)) {
	h.mu.Lock()
	h.replayer = fn
	h.mu.Unlock()
}

// Close closes the handler and its WebSocket hub.
func (h *Handler) Close() {
	if h.hub != nil {
		h.hub.Close()
	}
}

// RegisterRoutes registers the inspector routes on a ServeMux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/inspector/records", h.handleRecords)
	mux.HandleFunc("/api/inspector/records/", h.handleRecordDetail)
	mux.HandleFunc("/api/inspector/stats", h.handleStats)
	mux.HandleFunc("/api/inspector/clear", h.handleClear)
	mux.HandleFunc("/api/inspector/toggle", h.handleToggle)
	mux.HandleFunc("/api/inspector/ws", h.hub.HandleWebSocket)
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Set CORS headers.
	origin := h.allowedCORSOrigin(r)
	if origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	}

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	path := r.URL.Path

	switch {
	case path == "/api/inspector/records" || path == "/api/inspector/records/":
		h.handleRecords(w, r)
	case strings.HasPrefix(path, "/api/inspector/records/"):
		h.handleRecordDetail(w, r)
	case path == "/api/inspector/stats":
		h.handleStats(w, r)
	case path == "/api/inspector/clear":
		h.handleClear(w, r)
	case path == "/api/inspector/toggle":
		h.handleToggle(w, r)
	case path == "/api/inspector/ws":
		h.hub.HandleWebSocket(w, r)
	default:
		http.NotFound(w, r)
	}
}

// handleRecords handles GET /api/inspector/records.
// Supported query parameters:
//   - limit: max number of records (default 100)
//   - offset: records to skip (default 0)
//   - detail: "true" to return full Record objects instead of RecordSummary
//   - method: filter by HTTP method (case-insensitive)
//   - status: filter by exact status code (e.g. 200) or class (e.g. 2xx, 4xx, 5xx)
//   - q: case-insensitive substring match against path, host, or URL
func (h *Handler) handleRecords(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Parse and clamp pagination parameters.
	limit := parseIntParam(r, "limit", 100)
	if limit < 0 {
		limit = 100
	}
	offset := parseIntParam(r, "offset", 0)
	if offset < 0 {
		offset = 0
	}
	detail := r.URL.Query().Get("detail") == "true"

	filter := buildRecordFilter(r)

	if detail {
		var records []*Record
		if filter != nil {
			records = h.inspector.RecordsFiltered(limit, offset, filter)
		} else {
			records = h.inspector.Records(limit, offset)
		}
		writeJSON(w, records)
	} else {
		var summaries []*RecordSummary
		if filter != nil {
			summaries = h.inspector.RecordSummariesFiltered(limit, offset, filter)
		} else {
			summaries = h.inspector.RecordSummaries(limit, offset)
		}
		writeJSON(w, summaries)
	}
}

func buildRecordFilter(r *http.Request) func(*Record) bool {
	q := r.URL.Query()
	method := strings.ToUpper(strings.TrimSpace(q.Get("method")))
	statusRaw := strings.ToLower(strings.TrimSpace(q.Get("status")))
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))

	if method == "" && statusRaw == "" && search == "" {
		return nil
	}

	statusExact, statusClass := parseStatusFilter(statusRaw)
	return func(rec *Record) bool { return matchesRecord(rec, method, search, statusExact, statusClass) }
}

func parseStatusFilter(raw string) (int, int) {
	if raw == "" {
		return 0, 0
	}
	if len(raw) == 3 && strings.HasSuffix(raw, "xx") && raw[0] >= '1' && raw[0] <= '5' {
		return 0, int(raw[0] - '0')
	}
	code, err := strconv.Atoi(raw)
	if err != nil || code < 100 || code > 599 {
		return -1, 0
	}
	return code, 0
}

func matchesRecord(rec *Record, method, search string, statusExact, statusClass int) bool {
	if method != "" && strings.ToUpper(rec.Method) != method {
		return false
	}
	status := rec.Status
	if rec.Response != nil && rec.Response.Status != 0 {
		status = rec.Response.Status
	}
	if statusExact != 0 && status != statusExact {
		return false
	}
	if statusClass != 0 && status/100 != statusClass {
		return false
	}
	if search != "" {
		if !strings.Contains(strings.ToLower(rec.Path), search) &&
			!strings.Contains(strings.ToLower(rec.Host), search) &&
			!strings.Contains(strings.ToLower(rec.URL), search) {
			return false
		}
	}
	return true
}

// handleRecordDetail handles GET /api/inspector/records/{id} and
// POST /api/inspector/records/{id}/replay.
func (h *Handler) handleRecordDetail(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/inspector/records/")
	if strings.HasSuffix(rest, "/replay") {
		id := strings.TrimSuffix(rest, "/replay")
		h.handleReplay(w, r, id)
		return
	}

	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	id := rest
	if id == "" {
		http.Error(w, "Record ID required", http.StatusBadRequest)
		return
	}

	record := h.inspector.Get(id)
	if record == nil {
		http.Error(w, "Record not found", http.StatusNotFound)
		return
	}

	writeJSON(w, record)
}

// handleReplay handles POST /api/inspector/records/{id}/replay.
func (h *Handler) handleReplay(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.checkMutatingOrigin(w, r) {
		return
	}
	if id == "" {
		http.Error(w, "Record ID required", http.StatusBadRequest)
		return
	}

	h.mu.RLock()
	replayer := h.replayer
	h.mu.RUnlock()

	if replayer == nil {
		http.Error(w, "Replay not configured", http.StatusNotImplemented)
		return
	}

	record := h.inspector.Get(id)
	if record == nil {
		http.Error(w, "Record not found", http.StatusNotFound)
		return
	}

	status, err := replayer(r.Context(), record)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]any{
			successField: false,
			"status":     status,
			"error":      err.Error(),
		})
		return
	}

	writeJSON(w, map[string]any{
		successField: true,
		"status":     status,
	})
}

// handleStats handles GET /api/inspector/stats.
func (h *Handler) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	stats := struct {
		Count     int  `json:"count"`
		Capacity  int  `json:"capacity"`
		Enabled   bool `json:"enabled"`
		WSClients int  `json:"wsClients"`
	}{
		Count:     h.inspector.Count(),
		Capacity:  h.inspector.Capacity(),
		Enabled:   h.inspector.IsEnabled(),
		WSClients: h.hub.ClientCount(),
	}

	writeJSON(w, stats)
}

// handleClear handles POST /api/inspector/clear.
func (h *Handler) handleClear(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.checkMutatingOrigin(w, r) {
		return
	}

	h.inspector.Clear()
	h.hub.broadcast(WSMessage{Type: MsgTypeClear})

	writeJSON(w, map[string]bool{successField: true})
}

// handleToggle handles POST /api/inspector/toggle.
func (h *Handler) handleToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.checkMutatingOrigin(w, r) {
		return
	}

	// Toggle capture state.
	enabled := !h.inspector.IsEnabled()
	h.inspector.SetEnabled(enabled)

	writeJSON(w, map[string]bool{"enabled": enabled})
}

// parseIntParam parses an integer query parameter.
func parseIntParam(r *http.Request, name string, defaultVal int) int {
	s := r.URL.Query().Get(name)
	if s == "" {
		return defaultVal
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return defaultVal
	}
	return v
}

// allowedCORSOrigin determines the CORS origin to allow based on configuration.
// If corsOrigin is explicitly set, it is returned as-is.
// Otherwise, only localhost origins are allowed (e.g. http://localhost:4040).
func (h *Handler) allowedCORSOrigin(r *http.Request) string {
	h.mu.RLock()
	configured := h.corsOrigin
	h.mu.RUnlock()

	if configured != "" {
		return configured
	}

	// Default: only allow localhost-like origins.
	origin := r.Header.Get("Origin")
	if origin == "" {
		return ""
	}
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	if isLocalHostname(u.Hostname()) {
		return origin
	}
	return ""
}

// isOriginAllowed validates Origin for WebSocket upgrades and mutating POST
// endpoints. Requests without an Origin header (non-browser clients) are
// permitted.
func (h *Handler) isOriginAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if len(r.Header.Values("Origin")) == 0 {
		return true
	}

	h.mu.RLock()
	configured := h.corsOrigin
	h.mu.RUnlock()

	if len(r.Header.Values("Origin")) != 1 {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") ||
		u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") ||
		!strings.EqualFold(origin, u.Scheme+"://"+u.Host) {
		return false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
	}
	// A wildcard for read-only CORS is not permission to mutate or upgrade.
	if configured != "" {
		return strings.EqualFold(origin, configured)
	}
	if r.Host != "" && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	return isLocalHostname(u.Hostname())
}

func (h *Handler) checkMutatingOrigin(w http.ResponseWriter, r *http.Request) bool {
	if !h.isOriginAllowed(r) {
		http.Error(w, "Origin not allowed", http.StatusForbidden)
		return false
	}
	return true
}

// writeJSON writes a JSON response with 200 OK status.
func writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(data)
}
