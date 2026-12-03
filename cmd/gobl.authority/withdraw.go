package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/invopop/gobl"
	"github.com/invopop/gobl.authority/internal/config"
	"github.com/invopop/gobl.authority/internal/domain"
)

func withdrawCmd() *cobra.Command {
	return recordCmd("withdraw <address>", "Refuse an address from now on",
		`Withdraw an address: the authority answers 403 to its requests, so
its registration stops counting within 30 days, and its public record
is no longer served.`,
		"withdrawn", (*domain.Registrations).Withdraw)
}

func restoreCmd() *cobra.Command {
	return recordCmd("restore <address>", "Accept a withdrawn address again",
		`Restore a withdrawn address, so that it can register again.`,
		"restored", (*domain.Registrations).Restore)
}

// recordCmd builds a command applying fn to the record of the address
// given as its argument.
func recordCmd(use, short, long, done string, fn func(*domain.Registrations, context.Context, string) error) *cobra.Command {
	cfg := config.FromEnv()
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Long:  long + "\n\nThe CouchDB connection is read as for serve.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cfg.ConfigDir == "" {
				return gobl.ErrInput.WithReason("identity directory required: set --config-dir or CONFIG_DIR")
			}
			if cfg.CouchDBURL() == "" {
				return gobl.ErrInput.WithReason("CouchDB connection required: set --couchdb / COUCHDB_URL, or COUCHDB_HOST")
			}
			setup, cleanup, err := buildDomain(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer cleanup()
			if err := fn(setup.Registrations(), cmd.Context(), args[0]); err != nil {
				return gobl.ErrInput.WithCause(err)
			}
			_, _ = fmt.Fprintf(stdOut(cmd), "%s %s\n", args[0], done)
			return nil
		},
	}
	cmd.Flags().StringVar(&cfg.ConfigDir, "config-dir", cfg.ConfigDir, "directory holding the authority identity (env CONFIG_DIR)")
	cmd.Flags().StringVar(&cfg.CouchURL, "couchdb", cfg.CouchURL, "full CouchDB URL (env COUCHDB_URL; overrides the COUCHDB_* parts)")
	cmd.Flags().StringVar(&cfg.CouchDatabase, "couchdb-database", cfg.CouchDatabase, "CouchDB database name (env COUCHDB_DATABASE)")
	return cmd
}
