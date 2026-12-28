package server

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
)

// routerSnapshot is an immutable snapshot of all routing tables published
// atomically on every write so HTTP hot-path lookups are completely lock-free.
type routerSnapshot struct {
	subdomains map[string]*ClientSession
	hostnames  map[string]*ClientSession
	paths      map[string]*ClientSession
}

// Router manages the mapping between hostnames/paths and client sessions.
// It supports both subdomain-based routing (e.g., myapp.tunnel.example.com)
// and path-based routing (e.g., tunnel.example.com/myapp/).
type Router struct {
	domain          string
	domainLower     string
	subdomainSuffix string

	// Subdomain-based routes: subdomain -> client.
	// Mutated only under mu; readers use snap.
	subdomains map[string]*ClientSession

	// Custom hostname routes: hostname -> client.
	// Mutated only under mu; readers use snap.
	hostnames map[string]*ClientSession

	// Path-based routes: path prefix -> client.
	// Mutated only under mu; readers use snap.
	paths map[string]*ClientSession

	snap atomic.Pointer[routerSnapshot]
	mu   sync.RWMutex
}

// NewRouter creates a new router with the given base domain.
func NewRouter(domain string) *Router {
	domainLower := strings.ToLower(domain)
	r := &Router{
		domain:          domain,
		domainLower:     domainLower,
		subdomainSuffix: "." + domainLower,
		subdomains:      make(map[string]*ClientSession),
		hostnames:       make(map[string]*ClientSession),
		paths:           make(map[string]*ClientSession),
	}
	r.snap.Store(&routerSnapshot{
		subdomains: make(map[string]*ClientSession),
		hostnames:  make(map[string]*ClientSession),
		paths:      make(map[string]*ClientSession),
	})
	return r
}

func cloneRouteMap(src map[string]*ClientSession) map[string]*ClientSession {
	dst := make(map[string]*ClientSession, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// publishSnapshotLocked atomically publishes a copy-on-write snapshot.
// Only the map(s) flagged as dirty are cloned; unchanged maps are reused
// because published snapshots are strictly immutable.
func (r *Router) publishSnapshotLocked(subDirty, hostDirty, pathDirty bool) {
	old := r.snap.Load()
	next := &routerSnapshot{
		subdomains: old.subdomains,
		hostnames:  old.hostnames,
		paths:      old.paths,
	}
	if subDirty {
		next.subdomains = cloneRouteMap(r.subdomains)
	}
	if hostDirty {
		next.hostnames = cloneRouteMap(r.hostnames)
	}
	if pathDirty {
		next.paths = cloneRouteMap(r.paths)
	}
	r.snap.Store(next)
}

// isStaleOwner reports whether an existing route owner is safe to reclaim:
// a different *ClientSession* pointer whose underlying mux has already
// gone away. A nil Mux (as in some unit tests that construct a
// *ClientSession by hand) is never treated as stale, to avoid accidentally
// reclaiming routes in tests that don't wire up a real Mux.
//
// Reclaiming also requires the incoming client to belong to the same team
// as the stale owner (or either side to have no team, i.e. auth disabled
// or single-tenant deployments): without this, a client from team B
// racing to claim the exact subdomain team A's client just dropped (e.g.
// a network blip mid-reconnect) could transiently steal a route that
// legitimately belongs to team A, before team A's own reconnect attempt
// lands (see docs/architecture.md "Multi-tenancy").
func isStaleOwner(existing, incoming *ClientSession) bool {
	if existing == incoming || existing.Mux == nil || !existing.Mux.IsClosed() {
		return false
	}
	return existing.TeamName == "" || incoming.TeamName == "" || existing.TeamName == incoming.TeamName
}

// RegisterSubdomain registers a subdomain route for a client session. If
// the subdomain is currently held by a session whose connection has already
// died (Mux.IsClosed()) but hasn't been cleaned up yet server-side, the
// stale entry is reclaimed instead of rejecting the new registration:
// otherwise a client reconnecting faster than the old session's death is
// detected — e.g. a network blip with no clean FIN — would be wrongly
// told its own subdomain is "already registered").
func (r *Router) RegisterSubdomain(subdomain string, client *ClientSession) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	subdomain = strings.ToLower(subdomain)
	if existing, exists := r.subdomains[subdomain]; exists && !isStaleOwner(existing, client) {
		return fmt.Errorf("subdomain %q already registered", subdomain)
	}

	r.subdomains[subdomain] = client
	r.publishSnapshotLocked(true, false, false)
	return nil
}

// RegisterHostname registers a custom hostname route for a client session.
// See RegisterSubdomain's doc comment for the stale-owner reclaim rule.
func (r *Router) RegisterHostname(hostname string, client *ClientSession) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	hostname = strings.ToLower(hostname)
	if existing, exists := r.hostnames[hostname]; exists && !isStaleOwner(existing, client) {
		return fmt.Errorf("hostname %q already registered", hostname)
	}

	r.hostnames[hostname] = client
	r.publishSnapshotLocked(false, true, false)
	return nil
}

// RegisterPath registers a path-based route for a client session.
// See RegisterSubdomain's doc comment for the stale-owner reclaim rule.
func (r *Router) RegisterPath(pathPrefix string, client *ClientSession) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	pathPrefix = normalizePath(pathPrefix)
	if existing, exists := r.paths[pathPrefix]; exists && !isStaleOwner(existing, client) {
		return fmt.Errorf("path %q already registered", pathPrefix)
	}

	r.paths[pathPrefix] = client
	r.publishSnapshotLocked(false, false, true)
	return nil
}

// UnregisterSubdomain removes a single subdomain route, if present.
// Used when an individual tunnel is closed but the client connection
// (and its other tunnels) remain active.
func (r *Router) UnregisterSubdomain(subdomain string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := strings.ToLower(subdomain)
	if _, exists := r.subdomains[key]; !exists {
		return
	}
	delete(r.subdomains, key)
	r.publishSnapshotLocked(true, false, false)
}

// UnregisterHostname removes a single custom hostname route, if present.
func (r *Router) UnregisterHostname(hostname string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := strings.ToLower(hostname)
	if _, exists := r.hostnames[key]; !exists {
		return
	}
	delete(r.hostnames, key)
	r.publishSnapshotLocked(false, true, false)
}

// UnregisterPath removes a single path-prefix route, if present.
func (r *Router) UnregisterPath(pathPrefix string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := normalizePath(pathPrefix)
	if _, exists := r.paths[key]; !exists {
		return
	}
	delete(r.paths, key)
	r.publishSnapshotLocked(false, false, true)
}

// UnregisterRouteIfOwned removes the specific route entry only when the
// local router still maps that key to client. It is used for cluster
// conflict remediation, where blindly deleting by key could remove a newer
// local route that replaced the stale one after the heartbeat snapshot.
func (r *Router) UnregisterRouteIfOwned(entry RouteEntry, client *ClientSession) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch {
	case entry.Subdomain != "":
		key := strings.ToLower(entry.Subdomain)
		if r.subdomains[key] != client {
			return false
		}
		delete(r.subdomains, key)
		r.publishSnapshotLocked(true, false, false)
	case entry.Hostname != "":
		key := strings.ToLower(entry.Hostname)
		if r.hostnames[key] != client {
			return false
		}
		delete(r.hostnames, key)
		r.publishSnapshotLocked(false, true, false)
	case entry.PathPrefix != "":
		key := normalizePath(entry.PathPrefix)
		if r.paths[key] != client {
			return false
		}
		delete(r.paths, key)
		r.publishSnapshotLocked(false, false, true)
	default:
		return false
	}
	return true
}

// Unregister removes all routes for the given client session.
func (r *Router) Unregister(client *ClientSession) {
	r.mu.Lock()
	defer r.mu.Unlock()

	var subDirty, hostDirty, pathDirty bool

	// Remove subdomain routes.
	for subdomain, c := range r.subdomains {
		if c == client {
			delete(r.subdomains, subdomain)
			subDirty = true
		}
	}

	// Remove hostname routes.
	for hostname, c := range r.hostnames {
		if c == client {
			delete(r.hostnames, hostname)
			hostDirty = true
		}
	}

	// Remove path routes.
	for path, c := range r.paths {
		if c == client {
			delete(r.paths, path)
			pathDirty = true
		}
	}

	if subDirty || hostDirty || pathDirty {
		r.publishSnapshotLocked(subDirty, hostDirty, pathDirty)
	}
}

// LookupSubdomain returns the client session registered for the given
// subdomain, or nil if no client currently owns it. Unlike Route, this
// matches on the subdomain label itself rather than a full host header —
// used by P2P target matching (`wormhole connect <subdomain>`), which
// addresses peers by subdomain regardless of the public base domain.
func (r *Router) LookupSubdomain(subdomain string) *ClientSession {
	return r.snap.Load().subdomains[strings.ToLower(subdomain)]
}

// LookupHostname returns the client session registered for the given custom
// hostname, or nil if no client currently owns it.
func (r *Router) LookupHostname(hostname string) *ClientSession {
	return r.snap.Load().hostnames[strings.ToLower(stripPort(hostname))]
}

// LookupPath returns the client session matching the longest registered path
// prefix for reqPath, or nil if no path route matches.
func (r *Router) LookupPath(reqPath string) *ClientSession {
	return matchPathIn(r.snap.Load().paths, reqPath)
}

// Route resolves a host and path to a client session lock-free via the
// latest copy-on-write snapshot.
// It checks in order: custom hostname, subdomain, path prefix.
func (r *Router) Route(host, path string) *ClientSession {
	snap := r.snap.Load()

	// Strip port (IPv6-safe) and normalize case.
	host = strings.ToLower(stripPort(host))

	// 1. Try custom hostname match.
	if client, ok := snap.hostnames[host]; ok {
		return client
	}

	// 2. Try subdomain match.
	if subdomain := extractSubdomainWithSuffix(host, r.subdomainSuffix); subdomain != "" {
		if client, ok := snap.subdomains[subdomain]; ok {
			return client
		}
	}

	// 3. Try path prefix match (longest match wins).
	if len(snap.paths) == 0 {
		return nil
	}
	return matchPathIn(snap.paths, path)
}

// SubdomainURL returns the public URL for a subdomain.
func (r *Router) SubdomainURL(subdomain string, useTLS bool) string {
	scheme := schemeHTTP
	if useTLS {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s.%s", scheme, subdomain, r.domain)
}

// ActiveRoutes returns the number of active routes.
func (r *Router) ActiveRoutes() int {
	snap := r.snap.Load()
	return len(snap.subdomains) + len(snap.hostnames) + len(snap.paths)
}

// extractSubdomain extracts the subdomain from a host given the router's base domain.
// For example, "myapp.tunnel.example.com" with domain "tunnel.example.com" returns "myapp".
func (r *Router) extractSubdomain(host string) string {
	return extractSubdomainWithSuffix(host, r.subdomainSuffix)
}

// stripPort removes a trailing ":port" from host (IPv4, DNS, or IPv6 "[::1]:8080")
// and unwraps bare bracketed IPv6 literals ("[::1]" -> "::1").
func stripPort(host string) string {
	if !strings.ContainsRune(host, ':') {
		return host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
		return host[1 : len(host)-1]
	}
	return host
}

// extractSubdomainWithSuffix extracts a single-label subdomain from a
// lowercased, port-stripped host given a precomputed lowercase suffix (".domain").
func extractSubdomainWithSuffix(host, suffix string) string {
	if len(suffix) <= 1 || !strings.HasSuffix(host, suffix) {
		return ""
	}
	subdomain := host[:len(host)-len(suffix)]
	if subdomain == "" || strings.ContainsRune(subdomain, '.') {
		return ""
	}
	return subdomain
}

// extractSubdomain extracts a single-label subdomain from host given the base domain.
// Case-insensitive and IPv6/port-safe.
func extractSubdomain(host, domain string) string {
	if domain == "" {
		return ""
	}
	h := strings.ToLower(stripPort(host))
	return extractSubdomainWithSuffix(h, "."+strings.ToLower(domain))
}

// matchPathIn finds the client session matching the longest path prefix in paths.
func matchPathIn(paths map[string]*ClientSession, reqPath string) *ClientSession {
	reqPath = normalizePath(reqPath)

	var bestMatch *ClientSession
	bestLen := 0

	for prefix, client := range paths {
		if strings.HasPrefix(reqPath, prefix) && len(prefix) > bestLen {
			bestMatch = client
			bestLen = len(prefix)
		}
	}

	return bestMatch
}

// normalizePath ensures the path starts with "/" and ends with "/".
func normalizePath(p string) string {
	if p == "" {
		p = "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}
