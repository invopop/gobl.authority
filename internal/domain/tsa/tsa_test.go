package tsa_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/invopop/gobl.authority/internal/domain/tsa"
)

// provider is a time-stamping service signing with a self-signed
// certificate. alter changes each token before it is signed.
func provider(t *testing.T, alter func(*timestamp.Timestamp)) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test TSA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "application/timestamp-query", r.Header.Get("Content-Type"))
		body, _ := io.ReadAll(r.Body)
		req, err := timestamp.ParseRequest(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ts := &timestamp.Timestamp{
			HashAlgorithm:     req.HashAlgorithm,
			HashedMessage:     req.HashedMessage,
			Time:              time.Now().UTC().Truncate(time.Second),
			Nonce:             req.Nonce,
			Policy:            []int{1, 2, 3, 4},
			SerialNumber:      big.NewInt(42),
			AddTSACertificate: req.Certificates,
		}
		if alter != nil {
			alter(ts)
		}
		resp, err := ts.CreateResponseWithOpts(cert, key, crypto.SHA256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestStamp(t *testing.T) {
	ctx := context.Background()
	imprint := sha256.Sum256([]byte("thumbprint 2026-12-03T00:00:00Z"))

	srv := provider(t, nil)
	token, at, err := tsa.New(srv.URL).Stamp(ctx, imprint[:])
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), at, 5*time.Second)
	ts, err := timestamp.Parse(token)
	require.NoError(t, err, "the token alone is what a key carries")
	assert.Equal(t, imprint[:], ts.HashedMessage)
	assert.NotEmpty(t, ts.Certificates)

	t.Run("another imprint", func(t *testing.T) {
		srv := provider(t, func(ts *timestamp.Timestamp) { ts.HashedMessage = make([]byte, 32) })
		_, _, err := tsa.New(srv.URL).Stamp(ctx, imprint[:])
		require.ErrorContains(t, err, "another imprint")
	})
	t.Run("another nonce", func(t *testing.T) {
		srv := provider(t, func(ts *timestamp.Timestamp) { ts.Nonce = big.NewInt(7) })
		_, _, err := tsa.New(srv.URL).Stamp(ctx, imprint[:])
		require.ErrorContains(t, err, "another nonce")
	})
	t.Run("refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "no", http.StatusForbidden)
		}))
		defer srv.Close()
		_, _, err := tsa.New(srv.URL).Stamp(ctx, imprint[:])
		require.ErrorContains(t, err, "HTTP 403")
	})
	t.Run("not a response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("hello"))
		}))
		defer srv.Close()
		_, _, err := tsa.New(srv.URL).Stamp(ctx, imprint[:])
		require.ErrorContains(t, err, "tsa: response")
	})
	t.Run("unreachable", func(t *testing.T) {
		srv := httptest.NewServer(nil)
		srv.Close()
		_, _, err := tsa.New(srv.URL).Stamp(ctx, imprint[:])
		require.Error(t, err)
	})
	t.Run("bad URL", func(t *testing.T) {
		_, _, err := tsa.New("://").Stamp(ctx, imprint[:])
		require.Error(t, err)
	})
}
