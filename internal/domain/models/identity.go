package models

import (
	"github.com/invopop/gobl/net"
	"github.com/invopop/gobl/org"
)

// Identity is the authority's own address and the party it serves at
// /.well-known/gobl/who. Its signing keys are made by the service and
// are not part of it.
type Identity struct {
	// Domain is the authority's GOBL Net address.
	Domain net.Address
	// Party is the authority's own org.Party.
	Party *org.Party
}

// Address returns the authority's address.
func (i *Identity) Address() net.Address { return i.Domain }
