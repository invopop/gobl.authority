package domain

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/invopop/gobl/cal"
	"github.com/invopop/gobl/dsig"
	goblnet "github.com/invopop/gobl/net"

	"github.com/invopop/gobl.authority/internal/domain/models"
	"github.com/invopop/gobl.authority/internal/domain/repos"
)

// Signing key timing (spec §4.1).
const (
	// keyPeriod is the validity period of each signing key.
	keyPeriod = 24 * time.Hour
	// keyRenewal is how long before a key's valid_until its successor
	// is made.
	keyRenewal = time.Hour
	// keyLead is how far ahead of its valid_from a key is made, to be
	// time-stamped and published first.
	keyLead = 10 * time.Second
	// keyRetry is the wait before making a key again after a failure.
	keyRetry = 30 * time.Second
)

// KeyStore is the persistence contract for published public keys.
// repos.Keys (CouchDB) and repos.MemoryKeys (tests) both satisfy it.
type KeyStore interface {
	// Put stores a key.
	Put(ctx context.Context, key *models.Key) error
	// Get returns the key with the given ID or repos.ErrNotFound.
	Get(ctx context.Context, kid string) (*models.Key, error)
	// Valid returns the keys whose valid_until is later than at.
	Valid(ctx context.Context, at time.Time) ([]*models.Key, error)
}

// Stamper provides RFC 3161 time-stamp tokens: Stamp returns a token
// over a SHA-256 imprint and the time it states.
type Stamper interface {
	Stamp(ctx context.Context, imprint []byte) ([]byte, time.Time, error)
}

// Keys makes the authority's signing keys (spec §4.1). Each is valid
// for a day, time-stamped and published before its valid_from, and its
// private part is held in memory only, by this process: every instance
// of the service signs with its own key, and all serve each other's
// public keys from the shared store.
type Keys struct {
	store   KeyStore
	stamper Stamper
	log     *slog.Logger
	lead    time.Duration

	mu      sync.Mutex
	current *signingKey
	next    *signingKey
}

type signingKey struct {
	private     *dsig.PrivateKey
	from, until time.Time
}

// KeysOption configures NewKeys.
type KeysOption func(*Keys)

// WithKeyLead sets how far ahead of its valid_from a key is made.
func WithKeyLead(d time.Duration) KeysOption {
	return func(k *Keys) { k.lead = d }
}

// NewKeys prepares the signing key service. It has no key until Issue
// or Run makes one.
func NewKeys(store KeyStore, stamper Stamper, log *slog.Logger, opts ...KeysOption) *Keys {
	if log == nil {
		log = slog.Default()
	}
	k := &Keys{store: store, stamper: stamper, log: log, lead: keyLead}
	for _, opt := range opts {
		opt(k)
	}
	return k
}

// Issue makes a key, has it time-stamped, and publishes it. The key
// signs from its valid_from, replacing the one before it, whose private
// part is then dropped.
func (k *Keys) Issue(ctx context.Context) error {
	private := dsig.NewES256Key()
	pub := private.Public()
	// Signing times carry whole seconds, so the period starts on one.
	from := time.Now().UTC().Add(k.lead).Truncate(time.Second).Add(time.Second)
	until := from.Add(keyPeriod)
	vf, vu := cal.TimestampOf(from), cal.TimestampOf(until)
	pub.ValidFrom, pub.ValidUntil = &vf, &vu

	imprint, err := hex.DecodeString(goblnet.KeyTimestampImprint(pub))
	if err != nil || len(imprint) == 0 {
		return errors.New("keys: no time-stamp imprint for key")
	}
	token, at, err := k.stamper.Stamp(ctx, imprint)
	if err != nil {
		return fmt.Errorf("keys: time stamp: %w", err)
	}
	if at.After(from) {
		return fmt.Errorf("keys: time stamp %s is later than valid_from %s", at.UTC().Format(time.RFC3339), vf)
	}
	pub.Timestamp = base64.StdEncoding.EncodeToString(token)

	if err := k.store.Put(ctx, models.NewKey(pub)); err != nil {
		return fmt.Errorf("keys: publish: %w", err)
	}
	if !time.Now().Before(from) {
		return fmt.Errorf("keys: key %s was published after its valid_from", pub.ID())
	}
	k.mu.Lock()
	k.next = &signingKey{private: private, from: from, until: until}
	k.mu.Unlock()
	k.log.Info("keys.issued", "kid", pub.ID(), "valid_from", vf.String(), "valid_until", vu.String())
	return nil
}

// Current returns the key to sign with now, or ErrUnavailable when
// there is none: before the first key's valid_from, or when a
// successor could not be made in time.
func (k *Keys) Current() (*dsig.PrivateKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := time.Now()
	if k.next != nil && !now.Before(k.next.from) {
		k.current, k.next = k.next, nil
	}
	if k.current == nil || !now.Before(k.current.until) {
		k.current = nil
		return nil, ErrUnavailable.WithMessage("no signing key is valid yet; retry later")
	}
	return k.current.private, nil
}

// Ready reports whether there is a key to sign with now.
func (k *Keys) Ready() bool {
	_, err := k.Current()
	return err == nil
}

// Run keeps a signing key available until ctx ends: it makes one when
// there is none, and a successor an hour before the latest ends.
func (k *Keys) Run(ctx context.Context) {
	for {
		wait := time.Until(k.renewAt())
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		if err := k.Issue(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			k.log.Error("keys.issue_failed", "error", err.Error())
			select {
			case <-ctx.Done():
				return
			case <-time.After(keyRetry):
			}
		}
	}
}

// renewAt returns when the next key should be made: now when there is
// none.
func (k *Keys) renewAt() time.Time {
	k.mu.Lock()
	defer k.mu.Unlock()
	latest := k.next
	if latest == nil {
		latest = k.current
	}
	if latest == nil {
		return time.Now()
	}
	return latest.until.Add(-keyRenewal)
}

// Find returns the published key with the given ID, from any instance
// of the service, or ErrNotFound.
func (k *Keys) Find(ctx context.Context, kid string) (*dsig.PublicKey, error) {
	key, err := k.store.Get(ctx, kid)
	switch {
	case errors.Is(err, repos.ErrNotFound):
		return nil, ErrNotFound
	case err != nil:
		return nil, ErrInternal.WithCause(err)
	}
	return key.Key, nil
}

// Published returns the published keys whose period has not ended.
func (k *Keys) Published(ctx context.Context) ([]*dsig.PublicKey, error) {
	keys, err := k.store.Valid(ctx, time.Now())
	if err != nil {
		return nil, ErrInternal.WithCause(err)
	}
	out := make([]*dsig.PublicKey, len(keys))
	for i, key := range keys {
		out[i] = key.Key
	}
	return out, nil
}
