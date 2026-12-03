// Package repos handles persistence for the authority service: the
// CouchDB-backed (and in-memory, for tests) registration and key
// stores, and the filesystem-backed identity loader. Following the
// house style, repos exposes concrete structs and leaves interface
// definitions to their consumers in the domain package.
package repos

import (
	"context"
	"errors"
	"fmt"

	kivik "github.com/go-kivik/kivik/v4"
	"github.com/invopop/couch"
)

// Errors returned by the persistence layer.
var (
	// ErrNotFound means no record exists for the requested key.
	ErrNotFound = errors.New("repos: record not found")
	// ErrConflict means the underlying store rejected the update
	// because the supplied _rev is stale. Callers should re-Get
	// the record and retry.
	ErrConflict = errors.New("repos: revision conflict")
)

// Open opens the service's single database on the couch client, named
// by the client's prefix, creating it and syncing its design documents
// as needed.
func Open(ctx context.Context, client *couch.Client) (*kivik.DB, error) {
	if client == nil {
		return nil, errors.New("repos: couch client is required")
	}
	db := client.DB("")
	if err := client.Create(ctx, db); err != nil {
		return nil, fmt.Errorf("repos: create database: %w", err)
	}
	if err := client.SyncDesigns(ctx, db, []*couch.Design{keysDesign()}); err != nil {
		return nil, fmt.Errorf("repos: sync designs: %w", err)
	}
	return db, nil
}
