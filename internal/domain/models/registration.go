package models

import (
	"errors"
	"fmt"
	"time"

	"github.com/invopop/couch"
	"github.com/invopop/gobl/net"
	"github.com/invopop/gobl/tax"
)

// Registration is what the authority keeps for an address it registers
// (spec §7.1): the attestor and the attestation's signing time, whether
// the authority has withdrawn it, and the listing the subject asked
// for, if any. It is persisted in CouchDB under "registration:<address>".
type Registration struct {
	couch.Model
	Address net.Address `json:"address"`
	// Attestor is the attestor named in the authority's
	// countersignatures for the address.
	Attestor net.Address `json:"attestor"`
	// AttestedAt is the signing time of the attestor's countersignature.
	AttestedAt time.Time `json:"attested_at"`
	// WithdrawnAt is set when the authority refuses the address.
	WithdrawnAt *time.Time `json:"withdrawn_at,omitempty"`
	// Listing holds the details the subject asked to have listed.
	Listing *Listing `json:"listing,omitempty"`
}

// Listing is the part of a subject's party shown in its public record.
type Listing struct {
	Name  string        `json:"name,omitempty"`
	TaxID *tax.Identity `json:"tax_id,omitempty"`
}

// PartyRecord is the public record of a listed registration, served at
// /parties/<address>.
type PartyRecord struct {
	Address    net.Address   `json:"address"`
	Attestor   net.Address   `json:"attestor"`
	AttestedAt time.Time     `json:"attested_at"`
	Name       string        `json:"name,omitempty"`
	TaxID      *tax.Identity `json:"tax_id,omitempty"`
}

// RegistrationDocID returns the CouchDB document ID for an address.
func RegistrationDocID(addr net.Address) string {
	return "registration:" + string(addr)
}

// NewRegistration prepares an empty record for an address.
func NewRegistration(addr net.Address) *Registration {
	r := &Registration{Address: addr}
	r.ID = RegistrationDocID(addr)
	return r
}

// Withdrawn reports whether the authority has withdrawn the address.
func (r *Registration) Withdrawn() bool {
	return r != nil && r.WithdrawnAt != nil
}

// Validate reports whether the record can be stored.
func (r *Registration) Validate() error {
	if r == nil {
		return errors.New("models: nil registration")
	}
	if r.Address == "" {
		return errors.New("models: registration address is required")
	}
	if expected := RegistrationDocID(r.Address); r.ID != expected {
		return fmt.Errorf("models: registration _id %q does not match address %q", r.ID, expected)
	}
	return nil
}
