package domain

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	goblnet "github.com/invopop/gobl/net"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/invopop/gobl.authority/internal/domain/models"
	"github.com/invopop/gobl.authority/internal/domain/repos"
)

// testStamper returns a token holding the imprint, dated by at.
type testStamper struct {
	at  func() time.Time
	err error
}

func (s testStamper) Stamp(_ context.Context, imprint []byte) ([]byte, time.Time, error) {
	if s.err != nil {
		return nil, time.Time{}, s.err
	}
	at := time.Now()
	if s.at != nil {
		at = s.at()
	}
	return imprint, at, nil
}

// lateStore publishes a key only after its valid_from.
type lateStore struct{ *repos.MemoryKeys }

func (s lateStore) Put(ctx context.Context, key *models.Key) error {
	time.Sleep(time.Until(key.Key.ValidFrom.Time) + 10*time.Millisecond)
	return s.MemoryKeys.Put(ctx, key)
}

type failingStore struct{ *repos.MemoryKeys }

func (failingStore) Put(context.Context, *models.Key) error { return errors.New("down") }

func (failingStore) Get(context.Context, string) (*models.Key, error) {
	return nil, errors.New("down")
}

func (failingStore) Valid(context.Context, time.Time) ([]*models.Key, error) {
	return nil, errors.New("down")
}

func waitReady(t *testing.T, k *Keys) {
	t.Helper()
	require.Eventually(t, k.Ready, 3*time.Second, 5*time.Millisecond)
}

func TestKeysIssue(t *testing.T) {
	ctx := context.Background()
	store := repos.NewMemoryKeys()
	k := NewKeys(store, testStamper{}, nil, WithKeyLead(0))

	_, err := k.Current()
	require.ErrorIs(t, err, ErrUnavailable)
	assert.False(t, k.Ready())

	require.NoError(t, k.Issue(ctx))
	// The key is published, with its period and time stamp, before it
	// may sign.
	_, err = k.Current()
	require.ErrorIs(t, err, ErrUnavailable)
	published, err := k.Published(ctx)
	require.NoError(t, err)
	require.Len(t, published, 1)
	pub := published[0]
	assert.True(t, pub.ValidFrom.After(time.Now()))
	assert.Zero(t, pub.ValidFrom.Nanosecond())
	assert.Equal(t, 24*time.Hour, pub.ValidUntil.Sub(pub.ValidFrom.Time))
	token, err := base64.StdEncoding.DecodeString(pub.Timestamp)
	require.NoError(t, err)
	assert.Equal(t, goblnet.KeyTimestampImprint(pub), hex.EncodeToString(token))

	waitReady(t, k)
	first, err := k.Current()
	require.NoError(t, err)
	assert.Equal(t, pub.ID(), first.ID())
	found, err := k.Find(ctx, first.ID())
	require.NoError(t, err)
	assert.Equal(t, first.Thumbprint(), found.Thumbprint())
	_, err = k.Find(ctx, "unknown")
	require.ErrorIs(t, err, ErrNotFound)

	// A successor takes over at its valid_from; both stay published.
	require.NoError(t, k.Issue(ctx))
	still, err := k.Current()
	require.NoError(t, err)
	assert.Equal(t, first.ID(), still.ID())
	require.Eventually(t, func() bool {
		cur, err := k.Current()
		return err == nil && cur.ID() != first.ID()
	}, 3*time.Second, 5*time.Millisecond)
	published, err = k.Published(ctx)
	require.NoError(t, err)
	assert.Len(t, published, 2)
}

func TestKeysIssueFailures(t *testing.T) {
	ctx := context.Background()
	t.Run("no time stamp", func(t *testing.T) {
		store := repos.NewMemoryKeys()
		k := NewKeys(store, testStamper{err: errors.New("down")}, nil, WithKeyLead(0))
		require.ErrorContains(t, k.Issue(ctx), "time stamp: down")
		published, err := k.Published(ctx)
		require.NoError(t, err)
		assert.Empty(t, published)
		assert.False(t, k.Ready())
	})
	t.Run("time stamp later than valid_from", func(t *testing.T) {
		late := func() time.Time { return time.Now().Add(time.Minute) }
		k := NewKeys(repos.NewMemoryKeys(), testStamper{at: late}, nil, WithKeyLead(0))
		require.ErrorContains(t, k.Issue(ctx), "later than valid_from")
	})
	t.Run("published after valid_from", func(t *testing.T) {
		k := NewKeys(lateStore{repos.NewMemoryKeys()}, testStamper{}, nil, WithKeyLead(0))
		require.ErrorContains(t, k.Issue(ctx), "published after its valid_from")
		time.Sleep(20 * time.Millisecond)
		assert.False(t, k.Ready(), "a key published late never signs")
	})
	t.Run("store down", func(t *testing.T) {
		k := NewKeys(failingStore{}, testStamper{}, nil, WithKeyLead(0))
		require.ErrorContains(t, k.Issue(ctx), "publish: down")
		_, err := k.Find(ctx, "any")
		require.ErrorIs(t, err, ErrInternal)
		_, err = k.Published(ctx)
		require.ErrorIs(t, err, ErrInternal)
	})
}

func TestKeysExpire(t *testing.T) {
	k := NewKeys(repos.NewMemoryKeys(), testStamper{}, nil)
	private, err := k.Current()
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Nil(t, private)

	now := time.Now()
	k.current = &signingKey{from: now.Add(-25 * time.Hour), until: now.Add(-time.Hour)}
	_, err = k.Current()
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Nil(t, k.current, "an ended key is dropped")
}

func TestKeysRenewAt(t *testing.T) {
	k := NewKeys(repos.NewMemoryKeys(), testStamper{}, nil)
	assert.WithinDuration(t, time.Now(), k.renewAt(), time.Second)

	until := time.Now().Add(10 * time.Hour)
	k.current = &signingKey{until: until}
	assert.Equal(t, until.Add(-time.Hour), k.renewAt())

	later := until.Add(23 * time.Hour)
	k.next = &signingKey{until: later}
	assert.Equal(t, later.Add(-time.Hour), k.renewAt())
}

func TestKeysRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	k := NewKeys(repos.NewMemoryKeys(), testStamper{}, nil, WithKeyLead(0))
	done := make(chan struct{})
	go func() {
		k.Run(ctx)
		close(done)
	}()
	waitReady(t, k)
	published, err := k.Published(ctx)
	require.NoError(t, err)
	assert.Len(t, published, 1, "one key is made, and no successor until it is due")
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop")
	}

	// A failure is retried, and Run still stops with its context.
	ctx, cancel = context.WithCancel(context.Background())
	k = NewKeys(repos.NewMemoryKeys(), testStamper{err: errors.New("down")}, nil)
	done = make(chan struct{})
	go func() {
		k.Run(ctx)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop")
	}
}
