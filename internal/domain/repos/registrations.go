package repos

import (
	"context"
	"errors"
	"fmt"

	kivik "github.com/go-kivik/kivik/v4"
	"github.com/invopop/couch"
	"github.com/invopop/gobl/net"

	"github.com/invopop/gobl.authority/internal/domain/models"
)

// Registrations is a registration store backed by CouchDB. Document
// IDs follow registration:<address>.
type Registrations struct {
	db *kivik.DB
}

// NewRegistrations returns a registration store on db.
func NewRegistrations(db *kivik.DB) *Registrations {
	return &Registrations{db: db}
}

// Put creates or updates the record. On a revision conflict it returns
// ErrConflict so the caller can re-Get and retry.
func (r *Registrations) Put(ctx context.Context, reg *models.Registration) error {
	if err := reg.Validate(); err != nil {
		return err
	}
	if err := couch.Store(ctx, r.db, reg); err != nil {
		if errors.Is(err, couch.ErrAlreadyExists) {
			return ErrConflict
		}
		return fmt.Errorf("repos: store registration: %w", err)
	}
	return nil
}

// Get returns the record for an address or ErrNotFound.
func (r *Registrations) Get(ctx context.Context, address net.Address) (*models.Registration, error) {
	reg := new(models.Registration)
	reg.ID = models.RegistrationDocID(address)
	if err := couch.Fetch(ctx, r.db, reg); err != nil {
		if errors.Is(err, couch.ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("repos: fetch registration: %w", err)
	}
	return reg, nil
}
