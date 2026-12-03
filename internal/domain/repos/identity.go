package repos

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/invopop/gobl/net"
	"github.com/invopop/gobl/org"

	"github.com/invopop/gobl.authority/internal/domain/models"
)

// PartyFile is the file in the configuration directory holding the
// authority's own org.Party, served at /who. Its gobl: endpoint is the
// authority's address.
const PartyFile = "party.json"

// LoadIdentity reads the authority's party from configDir.
func LoadIdentity(configDir string) (*models.Identity, error) {
	id := new(models.Identity)
	pdata, err := os.ReadFile(filepath.Join(configDir, PartyFile))
	if err != nil {
		return nil, fmt.Errorf("repos: read party.json: %w", err)
	}
	id.Party = new(org.Party)
	if err := json.Unmarshal(pdata, id.Party); err != nil {
		return nil, fmt.Errorf("repos: parse party.json: %w", err)
	}
	ep := id.Party.Endpoint(net.Scheme)
	if ep == nil {
		return nil, errors.New("repos: party.json has no gobl: endpoint — set one before serving")
	}
	addr, err := net.ParseAddress(ep.URI.Opaque())
	if err != nil {
		return nil, fmt.Errorf("repos: party gobl endpoint %q is not a valid address: %w", ep.URI, err)
	}
	id.Domain = addr
	return id, nil
}

// ScaffoldOptions configure InitIdentity.
type ScaffoldOptions struct {
	Domain    net.Address
	ConfigDir string
	Force     bool   // overwrite existing files
	PartyName string // optional name to seed into party.json
}

// InitIdentity scaffolds an identity directory: a party.json template
// carrying the gobl:<domain> endpoint.
func InitIdentity(opts ScaffoldOptions) (*models.Identity, error) {
	if opts.Domain == "" {
		return nil, errors.New("repos: InitIdentity requires a Domain")
	}
	if err := opts.Domain.Validate(); err != nil {
		return nil, fmt.Errorf("repos: %w", err)
	}
	if opts.ConfigDir == "" {
		return nil, errors.New("repos: InitIdentity requires a ConfigDir")
	}
	if !opts.Force {
		if entries, _ := os.ReadDir(opts.ConfigDir); len(entries) > 0 {
			return nil, fmt.Errorf("repos: %s already exists and is not empty (use Force to overwrite)", opts.ConfigDir)
		}
	}
	if err := os.MkdirAll(opts.ConfigDir, 0o700); err != nil {
		return nil, fmt.Errorf("repos: create dirs: %w", err)
	}
	party := &org.Party{
		Name:      opts.PartyName,
		Endpoints: []*org.Endpoint{{URI: opts.Domain.URI()}},
	}
	data, err := json.MarshalIndent(party, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("repos: marshal party.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(opts.ConfigDir, PartyFile), data, 0o644); err != nil {
		return nil, fmt.Errorf("repos: write party.json: %w", err)
	}
	return LoadIdentity(opts.ConfigDir)
}
