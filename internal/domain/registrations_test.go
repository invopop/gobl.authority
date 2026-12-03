package domain

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/invopop/gobl"
	"github.com/invopop/gobl/head"
	goblnet "github.com/invopop/gobl/net"
	"github.com/stretchr/testify/assert"
)

// flakySender fails with errs in turn, then succeeds.
type flakySender struct {
	mu    sync.Mutex
	errs  []error
	calls int
}

func (s *flakySender) Send(context.Context, *gobl.Envelope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.calls <= len(s.errs) {
		return s.errs[s.calls-1]
	}
	return nil
}

func TestDeliver(t *testing.T) {
	backoff := deliveryBackoff
	deliveryBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { deliveryBackoff = backoff }()

	env := &gobl.Envelope{Head: head.NewHeader()}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	unavailable := fmt.Errorf("%w: down", goblnet.ErrUnavailable)
	rejected := fmt.Errorf("%w: no", goblnet.ErrInboxRejected)

	tests := []struct {
		name  string
		errs  []error
		calls int
	}{
		{"delivered", nil, 1},
		{"retried after a temporary failure", []error{unavailable, unavailable}, 3},
		{"given up after the last attempt", []error{unavailable, unavailable, unavailable}, 3},
		{"not retried after a rejection", []error{rejected}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &flakySender{errs: tt.errs}
			d := &Registrations{sender: s, log: log}
			d.deliver("alice.example", env)
			assert.Equal(t, tt.calls, s.calls)
		})
	}
}
