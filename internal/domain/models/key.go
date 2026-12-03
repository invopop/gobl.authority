package models

import (
	"github.com/invopop/couch"
	"github.com/invopop/gobl/dsig"
)

// Key is a public key the authority has published, as persisted in
// CouchDB under "key:<kid>". Only public keys are stored.
type Key struct {
	couch.Model
	Key *dsig.PublicKey `json:"key"`
}

// KeyDocID returns the CouchDB document ID for a key ID.
func KeyDocID(kid string) string {
	return "key:" + kid
}

// NewKey wraps a public key for storage.
func NewKey(pub *dsig.PublicKey) *Key {
	k := &Key{Key: pub}
	k.ID = KeyDocID(pub.ID())
	return k
}
