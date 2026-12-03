package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/invopop/gobl"
	goblnet "github.com/invopop/gobl/net"

	"github.com/invopop/gobl.authority/internal/domain/models"
)

// Identity serves the authority's own party at GET /who and verifies
// the request tokens presented for it.
type Identity struct {
	model  *models.Identity
	keys   *Keys
	client *goblnet.Client

	partyOnce sync.Once
	partyData []byte
	partyErr  error
}

func newIdentity(m *models.Identity, keys *Keys, client *goblnet.Client) *Identity {
	return &Identity{model: m, keys: keys, client: client}
}

// Address returns the authority's GOBL Net address.
func (d *Identity) Address() goblnet.Address { return d.model.Address() }

// VerifyRequest verifies the Authorization header of a who request (a
// bearer request token, spec §6) and returns the requester's address.
func (d *Identity) VerifyRequest(ctx context.Context, header string) (goblnet.Address, error) {
	return d.client.VerifyAuthorization(ctx, header, d.Address())
}

// PartyEnvelope returns the JSON of the authority's party envelope,
// from the authority to requester and signed for it (spec §5.1). The
// unsigned envelope is built once per process; each response gets its
// own signature.
func (d *Identity) PartyEnvelope(requester goblnet.Address) ([]byte, error) {
	key, err := d.keys.Current()
	if err != nil {
		return nil, err
	}
	d.partyOnce.Do(func() {
		env, err := gobl.Envelop(d.model.Party)
		if err != nil {
			d.partyErr = fmt.Errorf("identity: envelop party: %w", err)
			return
		}
		d.partyData, d.partyErr = json.Marshal(env)
	})
	if d.partyErr != nil {
		return nil, ErrInternal.WithCause(d.partyErr)
	}
	env := new(gobl.Envelope)
	if err := json.Unmarshal(d.partyData, env); err != nil {
		return nil, ErrInternal.WithCause(fmt.Errorf("identity: copy party envelope: %w", err))
	}
	if err := goblnet.Sign(env, key, d.Address(), requester); err != nil {
		return nil, ErrInternal.WithCause(fmt.Errorf("identity: sign party: %w", err))
	}
	data, err := json.Marshal(env)
	if err != nil {
		return nil, ErrInternal.WithCause(err)
	}
	return data, nil
}
