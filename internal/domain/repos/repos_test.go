package repos_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/invopop/gobl/cal"
	"github.com/invopop/gobl/dsig"
	"github.com/invopop/gobl/net"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/invopop/gobl.authority/internal/domain/models"
	"github.com/invopop/gobl.authority/internal/domain/repos"
)

func TestMemoryRegistrations(t *testing.T) {
	ctx := context.Background()
	s := repos.NewMemoryRegistrations()

	_, err := s.Get(ctx, "nobody.example")
	require.ErrorIs(t, err, repos.ErrNotFound)

	r := models.NewRegistration("alice.example")
	r.Attestor = "attest.example"
	require.NoError(t, s.Put(ctx, r))
	assert.NotEmpty(t, r.Rev)

	got, err := s.Get(ctx, "alice.example")
	require.NoError(t, err)
	assert.Equal(t, net.Address("attest.example"), got.Attestor)
	assert.False(t, got.Withdrawn())

	now := time.Now()
	got.WithdrawnAt = &now
	require.NoError(t, s.Put(ctx, got))
	require.ErrorIs(t, s.Put(ctx, r), repos.ErrConflict, "a stale revision is refused")

	fresh := models.NewRegistration("alice.example")
	require.ErrorIs(t, s.Put(ctx, fresh), repos.ErrConflict)

	require.Error(t, s.Put(ctx, &models.Registration{Address: "bob.example"}))
	require.Error(t, s.Put(ctx, new(models.Registration)))
	require.Error(t, (*models.Registration)(nil).Validate())
}

func TestMemoryKeys(t *testing.T) {
	ctx := context.Background()
	s := repos.NewMemoryKeys()
	key := func(until time.Time) *dsig.PublicKey {
		pub := dsig.NewES256Key().Public()
		ts := cal.TimestampOf(until)
		pub.ValidUntil = &ts
		return pub
	}
	now := time.Now()
	ended, valid := key(now.Add(-time.Hour)), key(now.Add(time.Hour))
	require.NoError(t, s.Put(ctx, models.NewKey(ended)))
	require.NoError(t, s.Put(ctx, models.NewKey(valid)))

	got, err := s.Get(ctx, ended.ID())
	require.NoError(t, err)
	assert.Equal(t, "key:"+ended.ID(), got.ID)
	_, err = s.Get(ctx, "unknown")
	require.ErrorIs(t, err, repos.ErrNotFound)

	keys, err := s.Valid(ctx, now)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, valid.ID(), keys[0].Key.ID())
}

func TestIdentity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "authority")
	id, err := repos.InitIdentity(repos.ScaffoldOptions{
		Domain:    "authority.example",
		ConfigDir: dir,
		PartyName: "Authority",
	})
	require.NoError(t, err)
	assert.Equal(t, net.Address("authority.example"), id.Address())
	assert.Equal(t, "Authority", id.Party.Name)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "only the party is kept on disk")
	assert.Equal(t, repos.PartyFile, entries[0].Name())

	loaded, err := repos.LoadIdentity(dir)
	require.NoError(t, err)
	assert.Equal(t, id.Address(), loaded.Address())

	opts := repos.ScaffoldOptions{Domain: "other.example", ConfigDir: dir}
	_, err = repos.InitIdentity(opts)
	require.ErrorContains(t, err, "not empty")
	opts.Force = true
	id, err = repos.InitIdentity(opts)
	require.NoError(t, err)
	assert.Equal(t, net.Address("other.example"), id.Address())

	_, err = repos.InitIdentity(repos.ScaffoldOptions{ConfigDir: dir})
	require.Error(t, err)
	_, err = repos.InitIdentity(repos.ScaffoldOptions{Domain: "nodots", ConfigDir: dir})
	require.Error(t, err)
	_, err = repos.InitIdentity(repos.ScaffoldOptions{Domain: "authority.example"})
	require.Error(t, err)

	party := filepath.Join(dir, repos.PartyFile)
	_, err = repos.LoadIdentity(t.TempDir())
	require.ErrorContains(t, err, "read party.json")
	require.NoError(t, os.WriteFile(party, []byte("{"), 0o644))
	_, err = repos.LoadIdentity(dir)
	require.ErrorContains(t, err, "parse party.json")
	require.NoError(t, os.WriteFile(party, []byte(`{"name":"Authority"}`), 0o644))
	_, err = repos.LoadIdentity(dir)
	require.ErrorContains(t, err, "no gobl: endpoint")
	require.NoError(t, os.WriteFile(party, []byte(`{"name":"A","endpoints":[{"uri":"gobl:nodots"}]}`), 0o644))
	_, err = repos.LoadIdentity(dir)
	require.ErrorContains(t, err, "not a valid address")
}
