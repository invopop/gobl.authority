package main

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/invopop/gobl"
	"github.com/invopop/gobl/net"

	"github.com/invopop/gobl.authority/internal/domain/repos"
)

type initOpts struct {
	configDir string
	name      string
	force     bool
}

func initCmd() *cobra.Command {
	opts := &initOpts{}
	cmd := &cobra.Command{
		Use:   "init <domain>",
		Short: "Scaffold a new authority identity (party.json)",
		Long: `Write a party.json template for a new authority deployment:

  <config-dir>/
    party.json

The party is served at /who, and its gobl: endpoint is the authority's
address. Signing keys are not part of it: "gobl.authority serve" makes
its own.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain, err := net.ParseAddress(args[0])
			if err != nil {
				return gobl.ErrInput.WithCause(err)
			}
			dir := opts.configDir
			if dir == "" {
				dir = defaultConfigDir(string(domain))
			}
			_, err = repos.InitIdentity(repos.ScaffoldOptions{
				Domain:    domain,
				ConfigDir: dir,
				Force:     opts.force,
				PartyName: opts.name,
			})
			if err != nil {
				return gobl.ErrInternal.WithCause(err)
			}
			slog.Info("initialised authority identity",
				"domain", string(domain),
				"config_dir", dir,
			)
			_, _ = fmt.Fprintf(stdOut(cmd), "authority identity created at %s\n", dir)
			return nil
		},
	}
	cmd.Flags().StringVar(&opts.configDir, "config-dir", "", "base directory for the authority identity (default ~/.config/gobl.authority/<domain>)")
	cmd.Flags().StringVar(&opts.name, "name", "", "party name to seed into party.json")
	cmd.Flags().BoolVarP(&opts.force, "force", "f", false, "overwrite an existing non-empty directory")
	return cmd
}

// defaultConfigDir resolves the standard XDG-style config path for
// the authority binary. If $HOME is unavailable (e.g. some
// containers), falls back to a relative path under the cwd so the
// command never panics.
func defaultConfigDir(domain string) string {
	home, err := os.UserConfigDir()
	if err != nil || home == "" {
		return filepath.Join(".config", "gobl.authority", domain)
	}
	return filepath.Join(home, "gobl.authority", domain)
}
