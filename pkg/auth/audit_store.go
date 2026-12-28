package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditQuery carries all filtering parameters for audit log retrieval.
type AuditQuery struct {
	// Type filters by event type (empty = all types).
	Type AuditEventType
	// From is the inclusive start time (zero = no lower bound).
	From time.Time
	// To is the inclusive end time (zero = no upper bound).
	To time.Time
	// TeamName filters by team (empty = all teams).
	TeamName string
	// SessionID filters by session (empty = all sessions).
	SessionID string
	// IP filters by client IP (empty = all IPs).
	IP string
	// Limit is the maximum number of events to return (0 = use store default).
	Limit int
	// Offset is the number of events to skip (for pagination).
	Offset int
}

// AuditStore is the persistence interface for audit events.
// Implementations must be safe for concurrent use.
type AuditStore interface {
	// Store persists a single audit event.
	Store(event AuditEvent) error
	// Query retrieves events matching the given filter.
	Query(q AuditQuery) ([]AuditEvent, error)
	// DeleteOlderThan removes all events with Timestamp strictly before
	// cutoff, returning the number of events removed. Used by the
	// server's periodic retention sweep to keep long-running, persistently
	// backed audit logs from growing without bound.
	DeleteOlderThan(cutoff time.Time) (int64, error)
	// Close releases any held resources.
	Close() error
}

// defaultQueryLimit caps unbounded queries in both store implementations.
const defaultQueryLimit = 1000

// ─── In-memory ring-buffer store ────────────────────────────────────────────

// MemoryAuditStore holds the most recent N audit events in memory.
// Older events are silently dropped when the buffer is full.
type MemoryAuditStore struct {
	mu    sync.RWMutex
	buf   []AuditEvent
	head  int // next write position (ring)
	count int // number of valid entries (≤ capacity)
	cap   int
}

// NewMemoryAuditStore creates a ring-buffer audit store with the given capacity.
// A capacity of 0 uses a default of 10 000.
func NewMemoryAuditStore(capacity int) *MemoryAuditStore {
	if capacity <= 0 {
		capacity = 10_000
	}
	return &MemoryAuditStore{
		buf: make([]AuditEvent, capacity),
		cap: capacity,
	}
}

// Store appends an event to the ring buffer.
func (m *MemoryAuditStore) Store(event AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.buf[m.head] = event
	m.head = (m.head + 1) % m.cap
	if m.count < m.cap {
		m.count++
	}
	return nil
}

// Query returns events matching the filter in reverse-chronological order
// (newest first), applying Offset and Limit.
func (m *MemoryAuditStore) Query(q AuditQuery) ([]AuditEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	limit := q.Limit
	if limit <= 0 {
		limit = defaultQueryLimit
	}

	matched := make([]AuditEvent, 0, min(limit, m.count))
	// Iterate from newest to oldest.
	for i := 0; i < m.count; i++ {
		idx := (m.head - 1 - i + m.cap) % m.cap
		ev := m.buf[idx]
		if !matchesFilter(ev, q) {
			continue
		}
		if q.Offset > 0 {
			q.Offset--
			continue
		}
		matched = append(matched, ev)
		if len(matched) >= limit {
			break
		}
	}
	return matched, nil
}

// DeleteOlderThan removes buffered events older than cutoff. The ring
// buffer already self-limits by count, so this is mainly useful for
// keeping Query() results free of stale entries when a long retention
// count is configured alongside a retention-day policy; it compacts the
// buffer in place.
func (m *MemoryAuditStore) DeleteOlderThan(cutoff time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	kept := make([]AuditEvent, 0, m.count)
	var removed int64
	for i := 0; i < m.count; i++ {
		idx := (m.head - 1 - i + m.cap) % m.cap
		ev := m.buf[idx]
		if ev.Timestamp.Before(cutoff) {
			removed++
			continue
		}
		kept = append(kept, ev)
	}

	// Reset the ring buffer and re-insert the kept events in chronological
	// order (kept is currently newest-first, so iterate in reverse).
	m.head = 0
	m.count = 0
	for i := len(kept) - 1; i >= 0; i-- {
		m.buf[m.head] = kept[i]
		m.head = (m.head + 1) % m.cap
		m.count++
	}

	return removed, nil
}

// Close is a no-op for the in-memory store.
func (m *MemoryAuditStore) Close() error { return nil }

// ─── SQLite-backed store ─────────────────────────────────────────────────────

// SQLiteAuditStore persists audit events to a SQLite database.
type SQLiteAuditStore struct {
	db *sql.DB
}

// SQLiteAuditStoreConfig configures the SQLite audit store.
type SQLiteAuditStoreConfig struct {
	// Path is the file path for the SQLite database.
	// Defaults to ~/.wormhole/audit.db when empty.
	Path string

	// CreateDir creates the parent directory if it doesn't exist.
	CreateDir bool
}

// DefaultSQLiteAuditStorePath returns the default audit database path.
func DefaultSQLiteAuditStorePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "./audit.db"
	}
	return filepath.Join(home, ".wormhole", "audit.db")
}

// NewSQLiteAuditStore opens (or creates) a SQLite audit store.
func NewSQLiteAuditStore(cfg SQLiteAuditStoreConfig) (*SQLiteAuditStore, error) {
	if cfg.Path == "" {
		cfg.Path = DefaultSQLiteAuditStorePath()
	}

	if cfg.CreateDir {
		if err := os.MkdirAll(filepath.Dir(cfg.Path), 0o700); err != nil {
			return nil, fmt.Errorf("create audit store directory: %w", err)
		}
	}

	db, err := openSQLite(cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("open audit db: %w", err)
	}

	s := &SQLiteAuditStore{db: db}
	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SQLiteAuditStore) initSchema() error {
	_, err := s.db.ExecContext(context.Background(), `
		CREATE TABLE IF NOT EXISTS audit_events (
			id         INTEGER  PRIMARY KEY AUTOINCREMENT,
			timestamp  DATETIME NOT NULL,
			type       TEXT     NOT NULL,
			ip         TEXT,
			team_name  TEXT,
			role       TEXT,
			session_id TEXT,
			subdomain  TEXT,
			tunnel_id  TEXT,
			protocol   TEXT,
			error      TEXT,
			details    TEXT
		);
		CREATE INDEX IF NOT EXISTS idx_audit_timestamp  ON audit_events(timestamp);
		CREATE INDEX IF NOT EXISTS idx_audit_type       ON audit_events(type);
		CREATE INDEX IF NOT EXISTS idx_audit_team       ON audit_events(team_name);
		CREATE INDEX IF NOT EXISTS idx_audit_session    ON audit_events(session_id);
	`)
	return err
}

// Store inserts one audit event into the database.
func (s *SQLiteAuditStore) Store(event AuditEvent) error {
	var detailsJSON string
	if len(event.Details) > 0 {
		b, err := json.Marshal(event.Details)
		if err != nil {
			return fmt.Errorf("marshal audit details: %w", err)
		}
		detailsJSON = string(b)
	}

	_, err := s.db.ExecContext(context.Background(), `
		INSERT INTO audit_events
			(timestamp, type, ip, team_name, role, session_id, subdomain, tunnel_id, protocol, error, details)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.Timestamp.UTC().Format(time.RFC3339Nano),
		string(event.Type),
		event.IP,
		event.TeamName,
		event.Role,
		event.SessionID,
		event.Subdomain,
		event.TunnelID,
		event.Protocol,
		event.Error,
		detailsJSON,
	)
	return err
}

// Drivers may return a DATETIME as a time or as the original RFC3339 text.
// Keep the on-disk UTC format and indexed comparisons compatible with old readers.
type auditTimestamp struct{ time.Time }

func (ts *auditTimestamp) Scan(src any) error {
	var text string
	switch v := src.(type) {
	case time.Time:
		ts.Time = v.UTC()
		return nil
	case string:
		text = v
	case []byte:
		text = string(v)
	default:
		return fmt.Errorf("unsupported audit timestamp type %T", src)
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return fmt.Errorf("parse audit timestamp: %w", err)
	}
	ts.Time = parsed.UTC()
	return nil
}

// staticQuery is the fully-parameterised audit query. Optional filters use
// the (? = ” OR col = ?) idiom: when the placeholder value is an empty
// string the condition is a tautology and the filter is skipped, so no
// dynamic SQL construction is ever needed.
const staticQuery = `
	SELECT timestamp, type, ip, team_name, role, session_id, subdomain, tunnel_id, protocol, error, details
	FROM audit_events
	WHERE (? = '' OR type       = ?)
	  AND (? = '' OR team_name  = ?)
	  AND (? = '' OR session_id = ?)
	  AND (? = '' OR ip         = ?)
	  AND (? = '' OR timestamp  >= ?)
	  AND (? = '' OR timestamp  <= ?)
	ORDER BY timestamp DESC, id DESC
	LIMIT ? OFFSET ?`

// Query retrieves audit events matching the given filter (newest first).
func (s *SQLiteAuditStore) Query(q AuditQuery) ([]AuditEvent, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = defaultQueryLimit
	}

	fromStr := ""
	if !q.From.IsZero() {
		fromStr = q.From.UTC().Format(time.RFC3339Nano)
	}
	toStr := ""
	if !q.To.IsZero() {
		toStr = q.To.UTC().Format(time.RFC3339Nano)
	}

	rows, err := s.db.QueryContext(context.Background(), staticQuery,
		string(q.Type), string(q.Type),
		q.TeamName, q.TeamName,
		q.SessionID, q.SessionID,
		q.IP, q.IP,
		fromStr, fromStr,
		toStr, toStr,
		limit, q.Offset,
	)
	if err != nil {
		return nil, fmt.Errorf("query audit events: %w", err)
	}
	defer rows.Close()

	var events []AuditEvent
	for rows.Next() {
		var (
			ev          AuditEvent
			timestamp   auditTimestamp
			detailsJSON sql.NullString
		)
		if err := rows.Scan(
			&timestamp,
			&ev.Type,
			&ev.IP,
			&ev.TeamName,
			&ev.Role,
			&ev.SessionID,
			&ev.Subdomain,
			&ev.TunnelID,
			&ev.Protocol,
			&ev.Error,
			&detailsJSON,
		); err != nil {
			return nil, fmt.Errorf("scan audit row: %w", err)
		}
		ev.Timestamp = timestamp.Time
		if detailsJSON.Valid && detailsJSON.String != "" {
			if err := json.Unmarshal([]byte(detailsJSON.String), &ev.Details); err != nil {
				return nil, fmt.Errorf("decode audit details: %w", err)
			}
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return events, nil
}

// DeleteOlderThan removes all rows with a timestamp strictly before
// cutoff, returning the number of rows deleted.
func (s *SQLiteAuditStore) DeleteOlderThan(cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(context.Background(),
		`DELETE FROM audit_events WHERE timestamp < ?`,
		cutoff.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return 0, fmt.Errorf("delete expired audit events: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count deleted audit events: %w", err)
	}
	return n, nil
}

// Close closes the underlying database.
func (s *SQLiteAuditStore) Close() error {
	return s.db.Close()
}

// ─── helpers ─────────────────────────────────────────────────────────────────

// matchesFilter returns true if ev satisfies all non-zero fields of q.
func matchesFilter(ev AuditEvent, q AuditQuery) bool {
	if q.Type != "" && ev.Type != q.Type {
		return false
	}
	if !q.From.IsZero() && ev.Timestamp.Before(q.From) {
		return false
	}
	if !q.To.IsZero() && ev.Timestamp.After(q.To) {
		return false
	}
	if q.TeamName != "" && ev.TeamName != q.TeamName {
		return false
	}
	if q.SessionID != "" && ev.SessionID != q.SessionID {
		return false
	}
	if q.IP != "" && ev.IP != q.IP {
		return false
	}
	return true
}
