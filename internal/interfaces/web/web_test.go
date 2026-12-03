package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/invopop/gobl"
	"github.com/invopop/gobl/cal"
	"github.com/invopop/gobl/cbc"
	"github.com/invopop/gobl/dsig"
	"github.com/invopop/gobl/head"
	goblnet "github.com/invopop/gobl/net"
	"github.com/invopop/gobl/note"
	"github.com/invopop/gobl/org"
	"github.com/invopop/gobl/tax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/invopop/gobl.authority/internal/domain"
	"github.com/invopop/gobl.authority/internal/domain/models"
	"github.com/invopop/gobl.authority/internal/domain/repos"
	"github.com/invopop/gobl.authority/internal/interfaces/web"
)

const (
	authAddr = goblnet.Address("authority.example")
	subAddr  = goblnet.Address("alice.example")
	attAddr  = goblnet.Address("attest.example")
	bobAddr  = goblnet.Address("bob.example")
)

// The signing key service is shared by every test: a key is usable
// only from the second after it is made.
var (
	keysOnce  sync.Once
	keyStore  = repos.NewMemoryKeys()
	keyring   *domain.Keys
	keyringOK error
)

type stamper struct{}

func (stamper) Stamp(context.Context, []byte) ([]byte, time.Time, error) {
	return []byte("token"), time.Now(), nil
}

func sharedKeys(t *testing.T) *domain.Keys {
	t.Helper()
	keysOnce.Do(func() {
		keyring = domain.NewKeys(keyStore, stamper{}, discardLogger(), domain.WithKeyLead(0))
		keyringOK = keyring.Issue(context.Background())
		for keyringOK == nil && !keyring.Ready() {
			time.Sleep(10 * time.Millisecond)
		}
	})
	require.NoError(t, keyringOK)
	return keyring
}

// mockFetcher serves the keys of the test participants, and the
// authority's own from its key store.
type mockFetcher struct {
	data map[string][]byte
	errs map[string]error
}

func (m *mockFetcher) Fetch(ctx context.Context, url string, _ http.Header) ([]byte, error) {
	if err, ok := m.errs[url]; ok {
		return nil, err
	}
	if d, ok := m.data[url]; ok {
		return d, nil
	}
	if kid, ok := strings.CutPrefix(url, authAddr.KeyURL("")); ok {
		if key, err := keyStore.Get(ctx, kid); err == nil {
			return json.Marshal(key.Key)
		}
	}
	return nil, goblnet.ErrFetchFailed
}

func (m *mockFetcher) Post(context.Context, string, []byte) error {
	return goblnet.ErrFetchFailed
}

// mockSender records the envelopes the authority delivers.
type mockSender struct {
	mu   sync.Mutex
	sent []*gobl.Envelope
	err  error
}

func (m *mockSender) Send(_ context.Context, env *gobl.Envelope) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, env)
	return m.err
}

func (m *mockSender) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sent)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type fixture struct {
	t        *testing.T
	subject  *dsig.PrivateKey
	attestor *dsig.PrivateKey
	fetcher  *mockFetcher
	client   *goblnet.Client
	registry *repos.MemoryRegistrations
	sender   *mockSender
	setup    *domain.Setup
	mux      http.Handler
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		t:        t,
		subject:  dsig.NewES256Key(),
		attestor: dsig.NewES256Key(),
		fetcher:  &mockFetcher{data: map[string][]byte{}, errs: map[string]error{}},
		registry: repos.NewMemoryRegistrations(),
		sender:   &mockSender{},
	}
	f.publish(subAddr, f.subject)
	f.publish(attAddr, f.attestor)
	// The client stands in for a receiver trusting the authority, too.
	f.client = goblnet.NewClient(goblnet.WithFetcher(f.fetcher), goblnet.WithAuthorities(authAddr), goblnet.WithKeyCacheTTL(0))
	f.setup = domain.New(domain.Deps{
		Identity: &models.Identity{
			Domain: authAddr,
			Party:  &org.Party{Name: "Authority", Endpoints: []*org.Endpoint{{URI: authAddr.URI()}}},
		},
		Keys:          sharedKeys(t),
		Registrations: f.registry,
		Client:        f.client,
		Sender:        f.sender,
		Attestors:     []goblnet.Address{attAddr},
		Logger:        discardLogger(),
	})
	f.mux = web.NewMux(f.setup, discardLogger())
	return f
}

func (f *fixture) publish(addr goblnet.Address, key *dsig.PrivateKey) {
	pub, _ := json.Marshal(key.Public())
	f.fetcher.data[addr.KeyURL(key.ID())] = pub
}

// party returns the subject's party envelope, attested by the fixture
// attestor.
func (f *fixture) party() *gobl.Envelope {
	f.t.Helper()
	env := f.envelop(&org.Party{
		Name:  "Alice",
		TaxID: &tax.Identity{Country: "ES", Code: "B98602642"},
	})
	require.NoError(f.t, goblnet.Countersign(env, f.attestor, attAddr, subAddr))
	return env
}

func (f *fixture) envelop(doc any) *gobl.Envelope {
	f.t.Helper()
	env, err := gobl.Envelop(doc)
	require.NoError(f.t, err)
	return env
}

// request returns the header of env signed by the subject for the
// authority, as it is delivered to be countersigned.
func (f *fixture) request(env *gobl.Envelope) *gobl.Envelope {
	f.t.Helper()
	req := goblnet.HeaderOnly(env)
	require.NoError(f.t, goblnet.Sign(req, f.subject, subAddr, authAddr))
	return req
}

// post delivers env to the authority's inbox and returns the status.
func (f *fixture) post(env *gobl.Envelope) int {
	f.t.Helper()
	body, err := json.Marshal(env)
	require.NoError(f.t, err)
	resp := f.do(http.MethodPost, goblnet.InboxPath, body, "")
	defer resp.Body.Close() //nolint:errcheck
	return resp.StatusCode
}

// delivered waits for the authority's nth delivery and returns it.
func (f *fixture) delivered(n int) *gobl.Envelope {
	f.t.Helper()
	require.Eventually(f.t, func() bool { return f.sender.count() >= n }, 2*time.Second, 5*time.Millisecond)
	f.sender.mu.Lock()
	defer f.sender.mu.Unlock()
	return f.sender.sent[n-1]
}

func (f *fixture) record() *models.Registration {
	f.t.Helper()
	rec, err := f.registry.Get(context.Background(), subAddr)
	require.NoError(f.t, err)
	return rec
}

func (f *fixture) bearer() string {
	f.t.Helper()
	token, err := goblnet.NewToken(f.subject, subAddr, authAddr)
	require.NoError(f.t, err)
	return "Bearer " + token
}

func (f *fixture) get(path string) *http.Response {
	return f.do(http.MethodGet, path, nil, f.bearer())
}

func (f *fixture) do(method, path string, body []byte, auth string) *http.Response {
	f.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec.Result()
}

func TestRegistration(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	env := f.party()

	require.Equal(t, http.StatusAccepted, f.post(f.request(env)))

	rec := f.record()
	assert.Equal(t, attAddr, rec.Attestor)
	assert.WithinDuration(t, time.Now(), rec.AttestedAt, 5*time.Second)
	assert.Nil(t, rec.Listing)

	// The authority delivers the header back to the subject with its
	// countersignature and a signature confirming the delivery.
	out := f.delivered(1)
	assert.Nil(t, out.Document)
	assert.Equal(t, env.Head.UUID, out.Head.UUID)
	assert.Equal(t, env.Head.Digest, out.Head.Digest)
	require.Len(t, out.Signatures, 2)
	require.NoError(t, f.client.VerifyHeaderDelivery(ctx, out, subAddr))
	var counter *head.SigningPayload
	for _, sig := range out.Signatures {
		p, err := head.SignedPayload(sig)
		require.NoError(t, err)
		if p.Sub != "" {
			counter = p
		}
	}
	require.NotNil(t, counter)
	assert.Equal(t, authAddr.String(), counter.Iss)
	assert.Equal(t, subAddr.String(), counter.Sub)
	assert.Equal(t, attAddr.String(), counter.Att)
	assert.Empty(t, counter.Aud)

	// The subject adds the countersignature to its party envelope, and
	// a receiver trusting the authority finds it verified.
	require.NoError(t, goblnet.AddCountersignatures(env, out))
	require.NoError(t, goblnet.Sign(env, f.subject, subAddr, bobAddr))
	end, err := f.client.VerifyEndorsement(ctx, env)
	require.NoError(t, err)
	assert.Equal(t, authAddr, end.Authority)
	assert.Equal(t, attAddr, end.Attestor)
}

func TestRegistrationWithDocument(t *testing.T) {
	f := newFixture(t)
	env := f.party()
	require.NoError(t, goblnet.Sign(env, f.subject, subAddr, authAddr))
	require.Equal(t, http.StatusAccepted, f.post(env))
	assert.Nil(t, f.delivered(1).Document)
}

func TestRenewalUsesTheKeptAttestation(t *testing.T) {
	f := newFixture(t)
	env := f.party()
	require.Equal(t, http.StatusAccepted, f.post(f.request(env)))
	first := f.record()

	// The attestor's key ends: its attestation was seen while the key
	// was valid, and still counts.
	delete(f.fetcher.data, attAddr.KeyURL(f.attestor.ID()))
	require.Equal(t, http.StatusAccepted, f.post(f.request(env)))
	assert.Equal(t, first.Rev, f.record().Rev, "an unchanged record is not written again")
	f.delivered(2)
}

func TestRecordOfAnotherDocument(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	doc := f.envelop(&note.Message{Content: "Hello"})

	// An unregistered subject is refused.
	require.Equal(t, http.StatusForbidden, f.post(f.request(doc)))

	require.Equal(t, http.StatusAccepted, f.post(f.request(f.party())))
	require.Equal(t, http.StatusAccepted, f.post(f.request(doc)))
	require.NoError(t, goblnet.AddCountersignatures(doc, f.delivered(2)))

	rec, err := f.client.VerifyRecord(ctx, doc)
	require.NoError(t, err)
	assert.Equal(t, authAddr, rec.Authority)
	assert.Equal(t, subAddr, rec.Subject)
	assert.Equal(t, attAddr, rec.Attestor)
	assert.Equal(t, 24*time.Hour, rec.NotAfter.Sub(rec.NotBefore))
	assert.NotEmpty(t, rec.Timestamp)
	assert.NotEmpty(t, rec.Imprint)
}

func TestInboxRejects(t *testing.T) {
	t.Run("invalid JSON", func(t *testing.T) {
		f := newFixture(t)
		resp := f.do(http.MethodPost, goblnet.InboxPath, []byte("{"), "")
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})
	t.Run("no header", func(t *testing.T) {
		f := newFixture(t)
		assert.Equal(t, http.StatusUnprocessableEntity, f.post(new(gobl.Envelope)))
	})
	t.Run("unsigned", func(t *testing.T) {
		f := newFixture(t)
		assert.Equal(t, http.StatusUnauthorized, f.post(goblnet.HeaderOnly(f.party())))
	})
	t.Run("for another address", func(t *testing.T) {
		f := newFixture(t)
		req := goblnet.HeaderOnly(f.party())
		require.NoError(t, goblnet.Sign(req, f.subject, subAddr, bobAddr))
		assert.Equal(t, http.StatusUnauthorized, f.post(req))
	})
	t.Run("document does not match the digest", func(t *testing.T) {
		f := newFixture(t)
		req := f.request(f.party())
		req.Document = f.envelop(&org.Party{Name: "Mallory"}).Document
		assert.NotEqual(t, http.StatusAccepted, f.post(req))
	})
	t.Run("subject key unavailable", func(t *testing.T) {
		f := newFixture(t)
		f.fetcher.errs[subAddr.KeyURL(f.subject.ID())] = goblnet.ErrUnavailable
		assert.Equal(t, http.StatusServiceUnavailable, f.post(f.request(f.party())))
	})
	t.Run("unattested", func(t *testing.T) {
		f := newFixture(t)
		env := f.envelop(&org.Party{Name: "Alice"})
		assert.Equal(t, http.StatusForbidden, f.post(f.request(env)))
		assert.Zero(t, f.sender.count())
	})
	t.Run("attested by an attestor not accepted", func(t *testing.T) {
		f := newFixture(t)
		other := dsig.NewES256Key()
		f.publish("other.example", other)
		env := f.envelop(&org.Party{Name: "Alice"})
		require.NoError(t, goblnet.Countersign(env, other, "other.example", subAddr))
		assert.Equal(t, http.StatusForbidden, f.post(f.request(env)))
	})
	t.Run("attested for another subject", func(t *testing.T) {
		f := newFixture(t)
		env := f.envelop(&org.Party{Name: "Alice"})
		require.NoError(t, goblnet.Countersign(env, f.attestor, attAddr, bobAddr))
		assert.Equal(t, http.StatusForbidden, f.post(f.request(env)))
	})
	t.Run("attestor key unavailable", func(t *testing.T) {
		f := newFixture(t)
		f.fetcher.errs[attAddr.KeyURL(f.attestor.ID())] = goblnet.ErrUnavailable
		assert.Equal(t, http.StatusServiceUnavailable, f.post(f.request(f.party())))
	})
	t.Run("attestor key has ended", func(t *testing.T) {
		f := newFixture(t)
		env := f.party()
		pub := f.attestor.Public()
		pub.ValidUntil = timestamp(time.Now().Add(-time.Minute))
		data, _ := json.Marshal(pub)
		f.fetcher.data[attAddr.KeyURL(f.attestor.ID())] = data
		assert.Equal(t, http.StatusForbidden, f.post(f.request(env)))
	})
}

func TestWithdrawal(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	env := f.party()
	env.Head.Meta = cbc.Meta{domain.ListingKey: "public"}
	require.NoError(t, goblnet.Sign(env, f.subject, subAddr, authAddr))
	require.Equal(t, http.StatusAccepted, f.post(env))

	require.NoError(t, f.setup.Registrations().Withdraw(ctx, subAddr.String()))
	assert.Equal(t, http.StatusForbidden, f.post(f.request(f.party())))
	resp := f.get("/parties/" + subAddr.String())
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	require.NoError(t, f.setup.Registrations().Restore(ctx, subAddr.String()))
	assert.Equal(t, http.StatusAccepted, f.post(f.request(f.party())))

	// An address may be withdrawn before it ever registers.
	require.NoError(t, f.setup.Registrations().Withdraw(ctx, bobAddr.String()))
	assert.ErrorIs(t, f.setup.Registrations().Restore(ctx, "nobody.example"), domain.ErrNotFound)
	assert.ErrorIs(t, f.setup.Registrations().Withdraw(ctx, "not an address"), domain.ErrValidation)
}

func TestListing(t *testing.T) {
	f := newFixture(t)
	path := "/parties/" + subAddr.String()

	// A subject is not listed until it asks.
	require.Equal(t, http.StatusAccepted, f.post(f.request(f.party())))
	assert.Equal(t, http.StatusNotFound, f.get(path).StatusCode)

	// A listing needs the party document.
	req := f.request(f.party())
	req.Head.Meta = cbc.Meta{domain.ListingKey: "public"}
	assert.Equal(t, http.StatusUnprocessableEntity, f.post(req))
	req = f.request(f.envelop(&note.Message{Content: "Hello"}))
	req.Document = f.envelop(&note.Message{Content: "Hello"}).Document
	req.Head.Meta = cbc.Meta{domain.ListingKey: "public"}
	assert.NotEqual(t, http.StatusAccepted, f.post(req))
	req = f.request(f.party())
	req.Head.Meta = cbc.Meta{domain.ListingKey: "maybe"}
	assert.Equal(t, http.StatusUnprocessableEntity, f.post(req))

	env := f.party()
	env.Head.Meta = cbc.Meta{domain.ListingKey: "public"}
	require.NoError(t, goblnet.Sign(env, f.subject, subAddr, authAddr))
	require.Equal(t, http.StatusAccepted, f.post(env))
	assert.Empty(t, f.delivered(2).Head.Meta, "the listing request is not returned")

	resp := f.get(path)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	out := new(models.PartyRecord)
	require.NoError(t, json.NewDecoder(resp.Body).Decode(out))
	assert.Equal(t, subAddr, out.Address)
	assert.Equal(t, attAddr, out.Attestor)
	assert.Equal(t, "Alice", out.Name)
	assert.Equal(t, "B98602642", out.TaxID.Code.String())

	// A request that says nothing keeps the listing.
	require.Equal(t, http.StatusAccepted, f.post(f.request(f.party())))
	assert.Equal(t, http.StatusOK, f.get(path).StatusCode)

	req = f.request(f.party())
	req.Head.Meta = cbc.Meta{domain.ListingKey: "private"}
	require.Equal(t, http.StatusAccepted, f.post(req))
	assert.Equal(t, http.StatusNotFound, f.get(path).StatusCode)

	assert.Equal(t, http.StatusNotFound, f.get("/parties/not%20an%20address").StatusCode)
}

func TestKeysEndpoints(t *testing.T) {
	f := newFixture(t)
	keys, err := f.setup.Keys().Published(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, keys)

	resp := f.do(http.MethodGet, goblnet.KeyPath(keys[0].ID()), nil, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	pub := new(dsig.PublicKey)
	require.NoError(t, json.NewDecoder(resp.Body).Decode(pub))
	assert.Equal(t, keys[0].ID(), pub.ID())
	assert.NotNil(t, pub.ValidFrom)
	assert.NotNil(t, pub.ValidUntil)
	assert.NotEmpty(t, pub.Timestamp)

	resp = f.do(http.MethodGet, goblnet.KeyPath("unknown"), nil, "")
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	resp = f.do(http.MethodGet, goblnet.JWKSPath, nil, "")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var set struct {
		Keys []*dsig.PublicKey `json:"keys"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&set))
	assert.Len(t, set.Keys, len(keys))
}

func TestWho(t *testing.T) {
	f := newFixture(t)
	resp := f.get(goblnet.WhoPath)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "private, max-age=300", resp.Header.Get("Cache-Control"))
	env := new(gobl.Envelope)
	require.NoError(t, json.NewDecoder(resp.Body).Decode(env))
	require.NoError(t, f.client.VerifyDelivery(context.Background(), env, subAddr))
	party, ok := env.Extract().(*org.Party)
	require.True(t, ok)
	assert.Equal(t, "Authority", party.Name)
}

func TestRequestAuth(t *testing.T) {
	f := newFixture(t)
	resp := f.do(http.MethodGet, goblnet.WhoPath, nil, "")
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	resp = f.do(http.MethodGet, goblnet.WhoPath, nil, "Bearer nonsense")
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	token, err := goblnet.NewToken(f.subject, subAddr, bobAddr)
	require.NoError(t, err)
	resp = f.do(http.MethodGet, goblnet.WhoPath, nil, "Bearer "+token)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	auth := f.bearer()
	f.fetcher.errs[subAddr.KeyURL(f.subject.ID())] = goblnet.ErrUnavailable
	resp = f.do(http.MethodGet, goblnet.WhoPath, nil, auth)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

func TestHealthAndReadiness(t *testing.T) {
	f := newFixture(t)
	assert.Equal(t, http.StatusOK, f.do(http.MethodGet, "/healthz", nil, "").StatusCode)
	assert.Equal(t, http.StatusOK, f.do(http.MethodGet, "/readyz", nil, "").StatusCode)

	// A service whose first key is not valid yet is not ready, and
	// answers 503 where it would have to sign.
	keys := domain.NewKeys(repos.NewMemoryKeys(), stamper{}, discardLogger())
	setup := domain.New(domain.Deps{
		Identity:      &models.Identity{Domain: authAddr, Party: &org.Party{Name: "Authority"}},
		Keys:          keys,
		Registrations: f.registry,
		Client:        f.client,
		Sender:        f.sender,
		Attestors:     []goblnet.Address{attAddr},
		Logger:        discardLogger(),
	})
	f.mux = web.NewMux(setup, discardLogger())
	assert.Equal(t, http.StatusServiceUnavailable, f.do(http.MethodGet, "/readyz", nil, "").StatusCode)
	assert.Equal(t, http.StatusServiceUnavailable, f.get(goblnet.WhoPath).StatusCode)
	assert.Equal(t, http.StatusServiceUnavailable, f.post(f.request(f.party())))
}

func timestamp(t time.Time) *cal.Timestamp {
	ts := cal.TimestampOf(t)
	return &ts
}
