package domain

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/invopop/gobl"
	"github.com/invopop/gobl/head"
	goblnet "github.com/invopop/gobl/net"

	"github.com/invopop/gobl.authority/internal/domain/models"
	"github.com/invopop/gobl.authority/internal/domain/repos"
)

const (
	// attestationAge is how long an attestation counts (spec §7).
	attestationAge = 366 * 24 * time.Hour
	// deliveryTimeout bounds one delivery to a subject's inbox.
	deliveryTimeout = 30 * time.Second
)

// deliveryBackoff holds the waits between attempts to deliver a
// countersignature: one attempt more than its length is made.
var deliveryBackoff = []time.Duration{2 * time.Second, 10 * time.Second}

// Registrations countersigns the envelopes subjects deliver to the
// authority (spec §7.1, §7.3), and keeps, for each address, the
// attestation that lets it.
type Registrations struct {
	store     RegistrationStore
	identity  *Identity
	keys      *Keys
	client    *goblnet.Client
	sender    Sender
	attestors map[goblnet.Address]bool
	log       *slog.Logger
}

func newRegistrations(store RegistrationStore, identity *Identity, keys *Keys, client *goblnet.Client, sender Sender, attestors []goblnet.Address, log *slog.Logger) *Registrations {
	accepted := make(map[goblnet.Address]bool, len(attestors))
	for _, a := range attestors {
		// The authority never names itself (spec §7).
		if canon, err := goblnet.ParseAddress(string(a)); err == nil && canon != identity.Address() {
			accepted[canon] = true
		}
	}
	return &Registrations{
		store:     store,
		identity:  identity,
		keys:      keys,
		client:    client,
		sender:    sender,
		attestors: accepted,
		log:       log,
	}
}

// Countersign handles an envelope delivered to the authority's inbox,
// with or without its document. The subject is the envelope's from
// address, which the delivery confirms it controls. The authority
// needs an attestation of the subject by an attestor it accepts, less
// than a year old: on this envelope, or kept from an earlier one. It
// then countersigns the header, naming the attestor, and delivers the
// header and its signatures back to the subject's inbox in the
// background. On a party envelope that is the subject's registration;
// on any other, a record of the signing time.
func (d *Registrations) Countersign(ctx context.Context, env *gobl.Envelope) error {
	if env == nil || env.Head == nil {
		return ErrValidation.WithMessage("envelope has no header")
	}
	if hasDocument(env) {
		if err := env.Validate(); err != nil {
			d.log.Warn("inbox.rejected", "reason", "validation", "error", err.Error())
			return ErrValidation.WithMessage("envelope failed validation: %s", err.Error())
		}
	}
	if err := d.client.VerifyHeaderDelivery(ctx, env, d.identity.Address()); err != nil {
		if errors.Is(err, goblnet.ErrUnavailable) {
			d.log.Warn("inbox.rejected", "reason", "verify_unavailable", "error", err.Error())
			return ErrUnavailable.WithMessage("could not reach the sender's key endpoint; retry later")
		}
		d.log.Warn("inbox.rejected", "reason", "verify_failed", "error", err.Error())
		return ErrUnauthorized.WithMessage("envelope is not signed by its sender for this authority: %s", err.Error())
	}
	subject, err := goblnet.ParseAddress(env.Head.From.Opaque())
	if err != nil {
		return ErrValidation.WithCause(err)
	}
	listing, listed, err := takeListing(env)
	if err != nil {
		d.log.Warn("inbox.rejected", "reason", "listing", "subject", string(subject))
		return err
	}

	rec, err := d.store.Get(ctx, subject)
	switch {
	case errors.Is(err, repos.ErrNotFound):
		rec = nil
	case err != nil:
		return ErrInternal.WithCause(err)
	}
	if rec.Withdrawn() {
		d.log.Warn("inbox.rejected", "reason", "withdrawn", "subject", string(subject))
		return ErrForbidden.WithMessage("the registration of %s has been withdrawn", subject)
	}

	att, changed, err := d.attestation(ctx, env, subject, rec)
	if err != nil {
		return err
	}
	if rec == nil {
		rec = models.NewRegistration(subject)
	}
	if changed || listed {
		rec.Attestor, rec.AttestedAt = att.Attestor, att.IssuedAt
		if listed {
			rec.Listing = listing
		}
		if err := d.store.Put(ctx, rec); err != nil {
			if errors.Is(err, repos.ErrConflict) {
				return ErrUnavailable.WithMessage("another request for %s is in progress; retry later", subject)
			}
			d.log.Error("inbox.persist_failed", "subject", string(subject), "error", err.Error())
			return ErrInternal.WithCause(err)
		}
	}

	key, err := d.keys.Current()
	if err != nil {
		return err
	}
	// The result has the header and the authority's two signatures:
	// its countersignature, and the one confirming the delivery.
	out := goblnet.HeaderOnly(env)
	out.Signatures = nil
	self := d.identity.Address()
	if err := goblnet.Countersign(out, key, self, subject, head.WithAttestor(att.Attestor.String())); err != nil {
		d.log.Error("inbox.countersign_failed", "subject", string(subject), "error", err.Error())
		return ErrInternal.WithCause(err)
	}
	if err := goblnet.Sign(out, key, self, subject); err != nil {
		d.log.Error("inbox.countersign_failed", "subject", string(subject), "error", err.Error())
		return ErrInternal.WithCause(err)
	}
	d.log.Info("inbox.accepted",
		"subject", string(subject),
		"envelope", out.Head.UUID.String(),
		"attestor", string(att.Attestor),
	)
	go d.deliver(subject, out)
	return nil
}

// attestation returns the attestation the authority names for subject:
// the most recent of those on env by an accepted attestor and the one
// kept in rec. One not seen before counts only while its attestor's
// key is valid (spec §7.1). It reports whether the result differs from
// the one kept, and fails with ErrForbidden when there is none.
func (d *Registrations) attestation(ctx context.Context, env *gobl.Envelope, subject goblnet.Address, rec *models.Registration) (*goblnet.Attestation, bool, error) {
	var kept, best *goblnet.Attestation
	if rec != nil && d.attestors[rec.Attestor] && time.Since(rec.AttestedAt) <= attestationAge {
		kept = &goblnet.Attestation{Attestor: rec.Attestor, IssuedAt: rec.AttestedAt}
		best = kept
	}
	var unavailable error
	for attestor := range d.attestors {
		found, err := d.client.FindAttestations(ctx, env, attestor, subject)
		if err != nil {
			if errors.Is(err, goblnet.ErrUnavailable) {
				unavailable = err
			}
			continue
		}
		for _, a := range found {
			seen := kept != nil && a.Attestor == kept.Attestor && a.IssuedAt.Equal(kept.IssuedAt)
			if seen || !a.Current {
				continue
			}
			if best == nil || a.IssuedAt.After(best.IssuedAt) {
				best = a
			}
		}
	}
	switch {
	case best != nil:
		return best, best != kept, nil
	case unavailable != nil:
		d.log.Warn("inbox.rejected", "reason", "attestor_unavailable", "subject", string(subject), "error", unavailable.Error())
		return nil, false, ErrUnavailable.WithMessage("could not reach an attestor's key endpoint; retry later")
	}
	d.log.Warn("inbox.rejected", "reason", "unattested", "subject", string(subject))
	return nil, false, ErrForbidden.WithMessage("%s has no current attestation from an attestor this authority accepts", subject)
}

// deliver sends a countersigned header to the subject's inbox, trying
// again after a temporary failure. The envelope is never signed again:
// a subject that does not receive it asks again (spec §7.1).
func (d *Registrations) deliver(subject goblnet.Address, env *gobl.Envelope) {
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), deliveryTimeout)
		err := d.sender.Send(ctx, env)
		cancel()
		if err == nil {
			d.log.Info("inbox.delivered", "subject", string(subject), "envelope", env.Head.UUID.String())
			return
		}
		if !errors.Is(err, goblnet.ErrUnavailable) || attempt >= len(deliveryBackoff) {
			d.log.Warn("inbox.delivery_failed",
				"subject", string(subject),
				"envelope", env.Head.UUID.String(),
				"attempts", attempt+1,
				"error", err.Error(),
			)
			return
		}
		time.Sleep(deliveryBackoff[attempt])
	}
}

// Find returns the registration kept for an address.
func (d *Registrations) Find(ctx context.Context, address string) (*models.Registration, error) {
	addr, err := goblnet.ParseAddress(address)
	if err != nil {
		return nil, ErrNotFound
	}
	rec, err := d.store.Get(ctx, addr)
	switch {
	case errors.Is(err, repos.ErrNotFound):
		return nil, ErrNotFound
	case err != nil:
		return nil, ErrInternal.WithCause(err)
	}
	return rec, nil
}

// Withdraw makes the authority refuse an address from now on (spec §7):
// its registration stops counting within 30 days.
func (d *Registrations) Withdraw(ctx context.Context, address string) error {
	addr, err := goblnet.ParseAddress(address)
	if err != nil {
		return ErrValidation.WithCause(err)
	}
	rec, err := d.store.Get(ctx, addr)
	switch {
	case errors.Is(err, repos.ErrNotFound):
		rec = models.NewRegistration(addr)
	case err != nil:
		return ErrInternal.WithCause(err)
	}
	now := time.Now().UTC()
	rec.WithdrawnAt = &now
	return d.put(ctx, rec)
}

// Restore lets a withdrawn address register again.
func (d *Registrations) Restore(ctx context.Context, address string) error {
	rec, err := d.Find(ctx, address)
	if err != nil {
		return err
	}
	rec.WithdrawnAt = nil
	return d.put(ctx, rec)
}

func (d *Registrations) put(ctx context.Context, rec *models.Registration) error {
	if err := d.store.Put(ctx, rec); err != nil {
		if errors.Is(err, repos.ErrConflict) {
			return ErrConflict.WithMessage("the record changed; try again")
		}
		return ErrInternal.WithCause(err)
	}
	return nil
}

func hasDocument(env *gobl.Envelope) bool {
	return env.Document != nil && !env.Document.IsEmpty()
}
