package main

import (
	"context"
	"fmt"
	"log/slog"

	kivik "github.com/go-kivik/kivik/v4"
	"github.com/invopop/couch"
	"github.com/invopop/gobl"
	goblnet "github.com/invopop/gobl/net"

	"github.com/invopop/gobl.authority/internal/config"
	"github.com/invopop/gobl.authority/internal/domain"
	"github.com/invopop/gobl.authority/internal/domain/repos"
	"github.com/invopop/gobl.authority/internal/domain/tsa"
)

// buildDomain wires the domain setup from configuration: it loads the
// identity, connects to CouchDB, and constructs the stores, GOBL Net
// client, and signing key service. The returned cleanup closes the
// CouchDB connection and must be called by the caller.
func buildDomain(ctx context.Context, cfg config.Config) (*domain.Setup, func(), error) {
	id, err := repos.LoadIdentity(cfg.ConfigDir)
	if err != nil {
		return nil, nil, gobl.ErrInternal.WithCause(err)
	}
	db, err := openDB(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	var attestors []goblnet.Address
	for _, v := range cfg.Attestors {
		addr, err := goblnet.ParseAddress(v)
		if err != nil {
			_ = db.Close()
			return nil, nil, gobl.ErrInput.WithReason("invalid attestor address %q", v)
		}
		attestors = append(attestors, addr)
	}
	setup := domain.New(domain.Deps{
		Identity:      id,
		Keys:          domain.NewKeys(repos.NewKeys(db), tsa.New(cfg.TimestampURL), slog.Default()),
		Registrations: repos.NewRegistrations(db),
		Attestors:     attestors,
		Client:        goblnet.NewClient(),
		Logger:        slog.Default(),
	})
	return setup, func() { _ = db.Close() }, nil
}

// openDB connects to CouchDB and opens the service's database.
func openDB(ctx context.Context, cfg config.Config) (*kivik.DB, error) {
	couchConf, err := cfg.CouchConfig()
	if err != nil {
		return nil, gobl.ErrInternal.WithCause(err)
	}
	client, err := couch.New(couchConf)
	if err != nil {
		return nil, gobl.ErrInternal.WithCause(fmt.Errorf("couch client: %w", err))
	}
	if err := client.Ping(ctx); err != nil {
		return nil, gobl.ErrInternal.WithCause(fmt.Errorf("couch ping: %w", err))
	}
	db, err := repos.Open(ctx, client)
	if err != nil {
		return nil, gobl.ErrInternal.WithCause(err)
	}
	return db, nil
}
