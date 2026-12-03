package domain

import (
	"github.com/invopop/gobl"
	"github.com/invopop/gobl/cbc"
	"github.com/invopop/gobl/org"

	"github.com/invopop/gobl.authority/internal/domain/models"
)

// ListingKey is the envelope header meta key with which a subject asks
// to be listed, or not, in the authority's public records:
// ListingPublic or ListingPrivate. Without it a listing is kept as it
// is, and a subject is not listed until it asks.
const ListingKey cbc.Key = "lookup-listing"

// Listing values.
const (
	ListingPublic  = "public"
	ListingPrivate = "private"
)

// takeListing reads and removes the listing request from env's header
// meta. It returns false when the request makes none, and a nil listing
// when the subject asks not to be listed. A public listing needs the
// subject's party as the envelope's document.
func takeListing(env *gobl.Envelope) (*models.Listing, bool, error) {
	v, ok := env.Head.Meta[ListingKey]
	if !ok {
		return nil, false, nil
	}
	delete(env.Head.Meta, ListingKey)
	if len(env.Head.Meta) == 0 {
		env.Head.Meta = nil
	}
	switch v {
	case ListingPrivate:
		return nil, true, nil
	case ListingPublic:
		if !hasDocument(env) {
			return nil, false, ErrValidation.WithMessage("a public listing needs the party document")
		}
		party, ok := env.Extract().(*org.Party)
		if !ok {
			return nil, false, ErrValidation.WithMessage("a public listing needs the party document")
		}
		return &models.Listing{Name: party.Name, TaxID: party.TaxID}, true, nil
	}
	return nil, false, ErrValidation.WithMessage("meta %s must be %q or %q", ListingKey, ListingPublic, ListingPrivate)
}

// PartyRecord returns the public record of rec, or nil when the
// subject is not listed or the authority has withdrawn it.
func PartyRecord(rec *models.Registration) *models.PartyRecord {
	if rec == nil || rec.Listing == nil || rec.Withdrawn() {
		return nil
	}
	return &models.PartyRecord{
		Address:    rec.Address,
		Attestor:   rec.Attestor,
		AttestedAt: rec.AttestedAt,
		Name:       rec.Listing.Name,
		TaxID:      rec.Listing.TaxID,
	}
}
