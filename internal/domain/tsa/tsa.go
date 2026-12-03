// Package tsa requests RFC 3161 time-stamp tokens from a time-stamping
// authority, for the keys the service publishes (spec §4.1).
package tsa

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/digitorus/timestamp"
)

// maxResponse caps the response read from the provider.
const maxResponse = 1 << 20

// Client requests time-stamp tokens from one provider.
type Client struct {
	url  string
	http *http.Client
}

// New returns a client for the provider at url. Credentials in the URL
// are sent as HTTP basic authentication.
func New(url string) *Client {
	return &Client{url: url, http: &http.Client{Timeout: 10 * time.Second}}
}

// Stamp returns a time-stamp token over imprint, a SHA-256 hash, and
// the time it states.
func (c *Client) Stamp(ctx context.Context, imprint []byte) ([]byte, time.Time, error) {
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("tsa: nonce: %w", err)
	}
	tsq := &timestamp.Request{
		HashAlgorithm: crypto.SHA256,
		HashedMessage: imprint,
		Certificates:  true,
		Nonce:         nonce,
	}
	body, err := tsq.Marshal()
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("tsa: request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("tsa: request: %w", err)
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("tsa: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("tsa: read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("tsa: HTTP %d", resp.StatusCode)
	}
	ts, err := timestamp.ParseResponse(data)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("tsa: response: %w", err)
	}
	if ts.HashAlgorithm != crypto.SHA256 || !bytes.Equal(ts.HashedMessage, imprint) {
		return nil, time.Time{}, errors.New("tsa: token covers another imprint")
	}
	if ts.Nonce == nil || ts.Nonce.Cmp(nonce) != 0 {
		return nil, time.Time{}, errors.New("tsa: token has another nonce")
	}
	return ts.RawToken, ts.Time, nil
}
