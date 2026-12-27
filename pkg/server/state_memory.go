package server

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// MemoryStateStore is a single-node in-memory implementation of StateStore.
// It provides no cross-node coordination; all state is local to the process.
// This is the default backend for single-node deployments.
type MemoryStateStore struct {
	mu          sync.RWMutex
	routes      map[string]RouteEntry // routeID (see RouteEntry.Key()) → route
	bySubdomain map[string]string     // lowercase subdomain → routeID
	byHostname  map[string]string     // lowercase hostname → routeID
	byPath      map[string]string     // normalized path prefix → routeID
	nodes       map[string]NodeInfo   // nodeID  → node
}

// NewMemoryStateStore creates a new in-memory state store.
func NewMemoryStateStore() *MemoryStateStore {
	return &MemoryStateStore{
		routes:      make(map[string]RouteEntry),
		bySubdomain: make(map[string]string),
		byHostname:  make(map[string]string),
		byPath:      make(map[string]string),
		nodes:       make(map[string]NodeInfo),
	}
}

func (m *MemoryStateStore) addIndexLocked(key string, entry RouteEntry) {
	if entry.Subdomain != "" {
		m.bySubdomain[strings.ToLower(entry.Subdomain)] = key
	}
	if entry.Hostname != "" {
		m.byHostname[strings.ToLower(entry.Hostname)] = key
	}
	if entry.PathPrefix != "" {
		m.byPath[normalizePath(entry.PathPrefix)] = key
	}
}

func (m *MemoryStateStore) removeIndexLocked(key string, entry RouteEntry) {
	if entry.Subdomain != "" {
		sub := strings.ToLower(entry.Subdomain)
		if m.bySubdomain[sub] == key {
			delete(m.bySubdomain, sub)
		}
	}
	if entry.Hostname != "" {
		host := strings.ToLower(entry.Hostname)
		if m.byHostname[host] == key {
			delete(m.byHostname, host)
		}
	}
	if entry.PathPrefix != "" {
		p := normalizePath(entry.PathPrefix)
		if m.byPath[p] == key {
			delete(m.byPath, p)
		}
	}
}

func (m *MemoryStateStore) RegisterRoute(entry RouteEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	key := entry.Key()

	// Reject in O(1) when the routing key is already owned by a
	// different route entry instead of silently overwriting it.
	if entry.Subdomain != "" {
		if existingID, ok := m.bySubdomain[strings.ToLower(entry.Subdomain)]; ok && existingID != key {
			return fmt.Errorf("%w: %s", ErrSubdomainConflict, routeDescription(entry))
		}
	}
	if entry.Hostname != "" {
		if existingID, ok := m.byHostname[strings.ToLower(entry.Hostname)]; ok && existingID != key {
			return fmt.Errorf("%w: %s", ErrSubdomainConflict, routeDescription(entry))
		}
	}
	if entry.PathPrefix != "" {
		if existingID, ok := m.byPath[normalizePath(entry.PathPrefix)]; ok && existingID != key {
			return fmt.Errorf("%w: %s", ErrSubdomainConflict, routeDescription(entry))
		}
	}

	if old, exists := m.routes[key]; exists {
		m.removeIndexLocked(key, old)
	}
	entry.RegisteredAt = time.Now()
	m.routes[key] = entry
	m.addIndexLocked(key, entry)
	return nil
}

// routeDescription returns a human-readable description of which routing
// key an entry claims, for error messages.
func routeDescription(entry RouteEntry) string {
	switch {
	case entry.Subdomain != "":
		return fmt.Sprintf("subdomain %q", entry.Subdomain)
	case entry.Hostname != "":
		return fmt.Sprintf("hostname %q", entry.Hostname)
	case entry.PathPrefix != "":
		return fmt.Sprintf("path prefix %q", entry.PathPrefix)
	default:
		return "route"
	}
}

func (m *MemoryStateStore) UnregisterRoute(clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for routeID, entry := range m.routes {
		if entry.ClientID == clientID {
			m.removeIndexLocked(routeID, entry)
			delete(m.routes, routeID)
		}
	}
	return nil
}

func (m *MemoryStateStore) UnregisterRouteEntry(routeID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry, exists := m.routes[routeID]; exists {
		m.removeIndexLocked(routeID, entry)
		delete(m.routes, routeID)
	}
	return nil
}

func (m *MemoryStateStore) LookupBySubdomain(subdomain string) (*RouteEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	routeID, ok := m.bySubdomain[strings.ToLower(subdomain)]
	if !ok {
		return nil, nil //nolint:nilnil // nil means "not found", which is not an error
	}
	e, exists := m.routes[routeID]
	if !exists {
		return nil, nil //nolint:nilnil // nil means "not found", which is not an error
	}
	return &e, nil
}

func (m *MemoryStateStore) LookupByHostname(hostname string) (*RouteEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	routeID, ok := m.byHostname[strings.ToLower(hostname)]
	if !ok {
		return nil, nil //nolint:nilnil // nil means "not found", which is not an error
	}
	e, exists := m.routes[routeID]
	if !exists {
		return nil, nil //nolint:nilnil // nil means "not found", which is not an error
	}
	return &e, nil
}

func (m *MemoryStateStore) LookupByPathPrefix(path string) (*RouteEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	reqPath := normalizePath(path)
	var bestID string
	bestLen := 0
	for prefix, routeID := range m.byPath {
		if strings.HasPrefix(reqPath, prefix) && len(prefix) > bestLen {
			bestID = routeID
			bestLen = len(prefix)
		}
	}
	if bestID == "" {
		return nil, nil //nolint:nilnil // nil means "not found", which is not an error
	}
	e, exists := m.routes[bestID]
	if !exists {
		return nil, nil //nolint:nilnil // nil means "not found", which is not an error
	}
	return &e, nil
}

func (m *MemoryStateStore) ListRoutes() ([]RouteEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]RouteEntry, 0, len(m.routes))
	for _, e := range m.routes {
		out = append(out, e)
	}
	return out, nil
}

func (m *MemoryStateStore) NodeHeartbeat(info NodeInfo) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	info.LastHeartbeat = time.Now()
	m.nodes[info.NodeID] = info
	return nil
}

func (m *MemoryStateStore) GetNodes() ([]NodeInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]NodeInfo, 0, len(m.nodes))
	for _, n := range m.nodes {
		out = append(out, n)
	}
	return out, nil
}

func (m *MemoryStateStore) EvictDeadNodes(olderThan time.Duration) error {
	threshold := time.Now().Add(-olderThan)

	m.mu.Lock()
	defer m.mu.Unlock()

	var deadNodes []string
	for id, n := range m.nodes {
		if n.LastHeartbeat.Before(threshold) {
			deadNodes = append(deadNodes, id)
		}
	}

	for _, id := range deadNodes {
		delete(m.nodes, id)
		// Remove routes owned by the dead node. Redis
		// relies on route TTL rather than an explicit sweep, but a
		// dead node's routes should disappear from ListRoutes/lookups
		// immediately rather than lingering until some unrelated TTL).
		for routeID, route := range m.routes {
			if route.NodeID == id {
				m.removeIndexLocked(routeID, route)
				delete(m.routes, routeID)
			}
		}
	}

	return nil
}

func (m *MemoryStateStore) Close() error { return nil }
