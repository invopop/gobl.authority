package repos

import (
	"context"
	"sync"
	"time"

	"github.com/invopop/gobl.authority/internal/domain/models"
)

// MemoryKeys is a thread-safe in-process key store for tests and
// local development.
type MemoryKeys struct {
	mu   sync.Mutex
	keys map[string]*models.Key
}

// NewMemoryKeys returns an empty in-memory key store.
func NewMemoryKeys() *MemoryKeys {
	return &MemoryKeys{keys: make(map[string]*models.Key)}
}

// Put stores a key.
func (m *MemoryKeys) Put(_ context.Context, key *models.Key) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys[key.ID] = key
	return nil
}

// Get returns the key with the given ID or ErrNotFound.
func (m *MemoryKeys) Get(_ context.Context, kid string) (*models.Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, ok := m.keys[models.KeyDocID(kid)]
	if !ok {
		return nil, ErrNotFound
	}
	return key, nil
}

// Valid returns the keys whose valid_until is later than at.
func (m *MemoryKeys) Valid(_ context.Context, at time.Time) ([]*models.Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*models.Key
	for _, key := range m.keys {
		if key.Key.ValidUntil != nil && key.Key.ValidUntil.After(at) {
			out = append(out, key)
		}
	}
	return out, nil
}
