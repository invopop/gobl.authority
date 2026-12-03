package repos

import (
	"context"
	"errors"
	"fmt"
	"time"

	kivik "github.com/go-kivik/kivik/v4"
	"github.com/invopop/couch"
	"github.com/invopop/gobl/cal"

	"github.com/invopop/gobl.authority/internal/domain/models"
)

// Keys is a store of published public keys backed by CouchDB. Document
// IDs follow key:<kid>, and a view lists keys by their valid_until.
type Keys struct {
	db *kivik.DB
}

const (
	keysDesignName  = "keys"
	keysDesignDocID = "_design/keys"
	keysViewByUntil = "by_valid_until"
)

// NewKeys returns a key store on db.
func NewKeys(db *kivik.DB) *Keys {
	return &Keys{db: db}
}

func keysDesign() *couch.Design {
	d := couch.NewDesign(keysDesignName)
	d.SetView(keysViewByUntil, &couch.View{
		Map: `function(doc) {
			if (doc._id.indexOf("key:") === 0 && doc.key && doc.key.valid_until) {
				emit(doc.key.valid_until, null);
			}
		}`,
	})
	return d
}

// Put stores a key.
func (r *Keys) Put(ctx context.Context, key *models.Key) error {
	if err := couch.Store(ctx, r.db, key); err != nil {
		if errors.Is(err, couch.ErrAlreadyExists) {
			return ErrConflict
		}
		return fmt.Errorf("repos: store key: %w", err)
	}
	return nil
}

// Get returns the key with the given ID or ErrNotFound.
func (r *Keys) Get(ctx context.Context, kid string) (*models.Key, error) {
	key := new(models.Key)
	key.ID = models.KeyDocID(kid)
	if err := couch.Fetch(ctx, r.db, key); err != nil {
		if errors.Is(err, couch.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("repos: fetch key: %w", err)
	}
	return key, nil
}

// Valid returns the keys whose valid_until is later than at.
func (r *Keys) Valid(ctx context.Context, at time.Time) ([]*models.Key, error) {
	rows := r.db.Query(ctx, keysDesignDocID, keysViewByUntil, kivik.Params(map[string]any{
		"startkey":     cal.TimestampOf(at).String(),
		"include_docs": true,
	}))
	defer rows.Close() //nolint:errcheck
	var out []*models.Key
	for rows.Next() {
		key := new(models.Key)
		if err := rows.ScanDoc(key); err != nil {
			return nil, fmt.Errorf("repos: couchdb view scan: %w", err)
		}
		out = append(out, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("repos: couchdb view: %w", err)
	}
	return out, nil
}
