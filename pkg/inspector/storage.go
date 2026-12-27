package inspector

import (
	"sync"
)

// Storage is a thread-safe ring buffer for storing records.
type Storage struct {
	mu       sync.RWMutex
	records  []*Record
	capacity int
	head     int // next write position
	count    int // current number of records
	index    map[string]int
}

// NewStorage creates a new storage with the given capacity.
func NewStorage(capacity int) *Storage {
	if capacity <= 0 {
		capacity = 1000
	}
	return &Storage{
		records:  make([]*Record, capacity),
		capacity: capacity,
		index:    make(map[string]int),
	}
}

// Add adds a record to the storage.
func (s *Storage) Add(r *Record) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// If we're overwriting an existing record, remove it from the index.
	if s.count == s.capacity {
		old := s.records[s.head]
		if old != nil {
			delete(s.index, old.ID)
		}
	}

	// Store the record.
	s.records[s.head] = r
	s.index[r.ID] = s.head

	// Update position.
	s.head = (s.head + 1) % s.capacity
	if s.count < s.capacity {
		s.count++
	}
}

// Get retrieves a record by ID.
func (s *Storage) Get(id string) *Record {
	s.mu.RLock()
	defer s.mu.RUnlock()

	idx, ok := s.index[id]
	if !ok {
		return nil
	}
	return s.records[idx]
}

// Update updates a record in the storage.
func (s *Storage) Update(r *Record) {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx, ok := s.index[r.ID]
	if !ok {
		return
	}
	s.records[idx] = r
}

// List returns records with pagination (newest first).
func (s *Storage) List(limit, offset int) []*Record {
	return s.ListFiltered(limit, offset, nil)
}

// ListFiltered returns records matching filter with pagination (newest first).
func (s *Storage) ListFiltered(limit, offset int, filter func(*Record) bool) []*Record {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.count == 0 {
		return nil
	}
	if offset < 0 {
		offset = 0
	}
	if limit < 0 {
		limit = 0
	}
	if filter == nil {
		if offset >= s.count {
			return nil
		}
		remaining := s.count - offset
		if limit == 0 || limit > remaining {
			limit = remaining
		}
		result := make([]*Record, 0, limit)
		pos := (s.head - 1 + s.capacity - offset) % s.capacity
		for i := 0; i < limit; i++ {
			if s.records[pos] != nil {
				result = append(result, s.records[pos])
			}
			pos = (pos - 1 + s.capacity) % s.capacity
		}
		return result
	}

	return s.filteredRecords(limit, offset, filter)
}

func (s *Storage) filteredRecords(limit, offset int, filter func(*Record) bool) []*Record {
	capHint := s.count
	if limit > 0 && limit < capHint {
		capHint = limit
	}
	result := make([]*Record, 0, capHint)
	pos := (s.head - 1 + s.capacity) % s.capacity
	skipped := 0
	for i := 0; i < s.count; i++ {
		r := s.records[pos]
		pos = (pos - 1 + s.capacity) % s.capacity
		if r == nil || !filter(r) {
			continue
		}
		if skipped < offset {
			skipped++
			continue
		}
		result = append(result, r)
		if limit > 0 && len(result) >= limit {
			break
		}
	}
	return result
}

// ListSummaries returns record summaries with pagination (newest first)
// without allocating an intermediate []*Record slice.
func (s *Storage) ListSummaries(limit, offset int) []*RecordSummary {
	return s.ListSummariesFiltered(limit, offset, nil)
}

// ListSummariesFiltered returns record summaries matching filter with pagination
// (newest first) without allocating an intermediate []*Record slice.
func (s *Storage) ListSummariesFiltered(limit, offset int, filter func(*Record) bool) []*RecordSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.count == 0 {
		return []*RecordSummary{}
	}
	if offset < 0 {
		offset = 0
	}
	if limit < 0 {
		limit = 0
	}
	if filter == nil {
		if offset >= s.count {
			return []*RecordSummary{}
		}
		remaining := s.count - offset
		if limit == 0 || limit > remaining {
			limit = remaining
		}
		summaries := make([]*RecordSummary, 0, limit)
		pos := (s.head - 1 + s.capacity - offset) % s.capacity
		for i := 0; i < limit; i++ {
			if s.records[pos] != nil {
				summaries = append(summaries, s.records[pos].Summary())
			}
			pos = (pos - 1 + s.capacity) % s.capacity
		}
		return summaries
	}

	return s.filteredSummaries(limit, offset, filter)
}

func (s *Storage) filteredSummaries(limit, offset int, filter func(*Record) bool) []*RecordSummary {
	capHint := s.count
	if limit > 0 && limit < capHint {
		capHint = limit
	}
	summaries := make([]*RecordSummary, 0, capHint)
	pos := (s.head - 1 + s.capacity) % s.capacity
	skipped := 0
	for i := 0; i < s.count; i++ {
		r := s.records[pos]
		pos = (pos - 1 + s.capacity) % s.capacity
		if r == nil || !filter(r) {
			continue
		}
		if skipped < offset {
			skipped++
			continue
		}
		summaries = append(summaries, r.Summary())
		if limit > 0 && len(summaries) >= limit {
			break
		}
	}
	return summaries
}

// Clear removes all records from the storage.
func (s *Storage) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.records = make([]*Record, s.capacity)
	s.index = make(map[string]int)
	s.head = 0
	s.count = 0
}

// Count returns the number of records in storage.
func (s *Storage) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.count
}

// Capacity returns the storage capacity.
func (s *Storage) Capacity() int {
	return s.capacity
}
