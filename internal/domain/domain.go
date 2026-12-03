// Package domain handles all the business logic for the authority
// service: making its daily signing keys, checking that the subject of
// a request is attested, countersigning its envelope, and delivering
// the countersignature back. Setup wires the domain services together
// and is the single object handed to the transport adapters in
// interfaces/.
package domain

import (
	"context"
	"log/slog"

	"github.com/invopop/gobl"
	goblnet "github.com/invopop/gobl/net"

	"github.com/invopop/gobl.authority/internal/domain/models"
)

// RegistrationStore is the persistence contract the registrations
// service depends on. repos.Registrations (CouchDB) and
// repos.MemoryRegistrations (tests) both satisfy it.
type RegistrationStore interface {
	// Put creates or updates the record, or returns repos.ErrConflict.
	Put(ctx context.Context, reg *models.Registration) error
	// Get returns the record for an address or repos.ErrNotFound.
	Get(ctx context.Context, address goblnet.Address) (*models.Registration, error)
}

// Sender delivers an envelope to the inbox of its to address.
// *goblnet.Client satisfies it.
type Sender interface {
	Send(ctx context.Context, env *gobl.Envelope) error
}

// Deps bundles the constructed resources handed to New.
type Deps struct {
	// Identity is the authority's address and party.
	Identity *models.Identity
	// Keys makes the authority's signing keys.
	Keys *Keys
	// Registrations persists registration records.
	Registrations RegistrationStore
	// Client verifies incoming envelopes and request tokens.
	Client *goblnet.Client
	// Sender delivers countersignatures to subjects. Defaults to Client.
	Sender Sender
	// Attestors lists the attestors the authority accepts and names in
	// its countersignatures.
	Attestors []goblnet.Address
	// Logger receives domain event logs. Defaults to slog.Default().
	Logger *slog.Logger
}

// Setup holds all the domain resources together.
type Setup struct {
	identity      *Identity
	keys          *Keys
	registrations *Registrations
}

// New prepares the domain setup from its constructed dependencies.
func New(d Deps) *Setup {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Sender == nil {
		d.Sender = d.Client
	}
	s := new(Setup)
	s.keys = d.Keys
	s.identity = newIdentity(d.Identity, d.Keys, d.Client)
	s.registrations = newRegistrations(d.Registrations, s.identity, d.Keys, d.Client, d.Sender, d.Attestors, d.Logger)
	return s
}

// Identity returns the identity domain service.
func (s *Setup) Identity() *Identity { return s.identity }

// Keys returns the signing key service.
func (s *Setup) Keys() *Keys { return s.keys }

// Registrations returns the registrations domain service.
func (s *Setup) Registrations() *Registrations { return s.registrations }
