package auth

import (
	"sync"
	"time"
)

// Store defines the interface for persisting authentication data.
// Implementations can be in-memory (default) or persistent (SQLite).
type Store interface {
	// Team operations.
	SaveTeam(team *TeamInfo) error
	GetTeam(name string) (*TeamInfo, error)
	ListTeams() ([]TeamInfo, error)
	DeleteTeam(name string) error

	// Token revocation operations.
	SaveRevokedToken(tokenID string, expiresAt time.Time) error
	IsTokenRevoked(tokenID string) (bool, error)
	RemoveRevokedToken(tokenID string) error
	CleanupExpiredRevocations() (int, error)
	CountRevokedTokens() (int, error)

	// Close releases any resources held by the store.
	Close() error
}

// MemoryStore implements Store using in-memory maps.
// This is the default, zero-persistence backend.
type MemoryStore struct {
	mu            sync.RWMutex
	teams         map[string]*TeamInfo
	revokedTokens map[string]time.Time
}

// NewMemoryStore creates a new in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		teams:         make(map[string]*TeamInfo),
		revokedTokens: make(map[string]time.Time),
	}
}

// SaveTeam saves a team to memory.
func (s *MemoryStore) SaveTeam(team *TeamInfo) error {
	// Copy to prevent external modification.
	teamCopy := *team
	s.mu.Lock()
	s.teams[team.Name] = &teamCopy
	s.mu.Unlock()
	return nil
}

// GetTeam retrieves a team from memory.
func (s *MemoryStore) GetTeam(name string) (*TeamInfo, error) {
	s.mu.RLock()
	team, ok := s.teams[name]
	if !ok {
		s.mu.RUnlock()
		return nil, ErrTeamNotFound
	}
	// Return a copy to prevent external modification.
	teamCopy := *team
	s.mu.RUnlock()
	return &teamCopy, nil
}

// ListTeams returns all teams from memory.
func (s *MemoryStore) ListTeams() ([]TeamInfo, error) {
	s.mu.RLock()
	teams := make([]TeamInfo, 0, len(s.teams))
	for _, team := range s.teams {
		teams = append(teams, *team)
	}
	s.mu.RUnlock()
	return teams, nil
}

// DeleteTeam removes a team from memory.
func (s *MemoryStore) DeleteTeam(name string) error {
	s.mu.Lock()
	delete(s.teams, name)
	s.mu.Unlock()
	return nil
}

// SaveRevokedToken saves a revoked token to memory.
func (s *MemoryStore) SaveRevokedToken(tokenID string, expiresAt time.Time) error {
	s.mu.Lock()
	s.revokedTokens[tokenID] = expiresAt
	s.mu.Unlock()
	return nil
}

// IsTokenRevoked checks if a token is revoked.
func (s *MemoryStore) IsTokenRevoked(tokenID string) (bool, error) {
	s.mu.RLock()
	_, revoked := s.revokedTokens[tokenID]
	s.mu.RUnlock()
	return revoked, nil
}

// RemoveRevokedToken removes a token from the revocation list.
func (s *MemoryStore) RemoveRevokedToken(tokenID string) error {
	s.mu.Lock()
	delete(s.revokedTokens, tokenID)
	s.mu.Unlock()
	return nil
}

// CleanupExpiredRevocations removes expired revocation entries.
func (s *MemoryStore) CleanupExpiredRevocations() (int, error) {
	now := time.Now()
	cleaned := 0

	s.mu.Lock()
	for tokenID, expiresAt := range s.revokedTokens {
		// Skip permanent revocations (zero time).
		if expiresAt.IsZero() {
			continue
		}
		// Remove if the token would have expired by now.
		if now.After(expiresAt) {
			delete(s.revokedTokens, tokenID)
			cleaned++
		}
	}
	s.mu.Unlock()

	return cleaned, nil
}

// CountRevokedTokens returns the number of revoked tokens.
func (s *MemoryStore) CountRevokedTokens() (int, error) {
	s.mu.RLock()
	n := len(s.revokedTokens)
	s.mu.RUnlock()
	return n, nil
}

// Close is a no-op for memory store.
func (s *MemoryStore) Close() error {
	return nil
}
