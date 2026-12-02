package config_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/invopop/gobl.authority/internal/config"
)

func TestFromEnvReadsCouchParts(t *testing.T) {
	t.Setenv("CONFIG_DIR", "/etc/authority")
	t.Setenv("COUCHDB_HOST", "couchdb-svc.default")
	t.Setenv("COUCHDB_USERNAME", "authority")
	t.Setenv("COUCHDB_PASSWORD", "s3cr3t/p@ss")
	t.Setenv("COUCHDB_DATABASE", "gobl-authority")
	t.Setenv("LOOKUP_BASE_URL", "https://authority.example")

	cfg := config.FromEnv()
	assert.Equal(t, "/etc/authority", cfg.ConfigDir)
	assert.Equal(t, "gobl-authority", cfg.CouchDatabase)
	assert.Equal(t, "https://authority.example", cfg.LookupBaseURL)

	// Assembled URL uses the defaults for scheme/port and encodes the
	// password's special characters.
	u := cfg.CouchDBURL()
	assert.Equal(t, "http://authority:s3cr3t%2Fp%40ss@couchdb-svc.default:5984", u)

	// Redacted form drops the credentials — safe for logging.
	assert.Equal(t, "http://couchdb-svc.default:5984", cfg.CouchDBRedacted())
}

func TestCouchURLTakesPrecedence(t *testing.T) {
	cfg := config.Config{
		CouchURL:  "http://admin:pass@localhost:5984",
		CouchHost: "ignored.example",
	}
	assert.Equal(t, "http://admin:pass@localhost:5984", cfg.CouchDBURL())
	assert.Equal(t, "http://localhost:5984", cfg.CouchDBRedacted())
}

func TestCouchDBURLEmptyWithoutHostOrURL(t *testing.T) {
	assert.Empty(t, config.Config{}.CouchDBURL())
	assert.Empty(t, config.Config{}.CouchDBRedacted())
}

func TestCouchDBURLUsernameOnly(t *testing.T) {
	cfg := config.Config{CouchScheme: "https", CouchHost: "db.example", CouchPort: "6984", CouchUsername: "u"}
	assert.Equal(t, "https://u@db.example:6984", cfg.CouchDBURL())
}

func TestHTTPPortPrecedence(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		assert.Equal(t, config.DefaultHTTPPort, config.FromEnv().HTTPPort)
	})
	t.Run("PORT", func(t *testing.T) {
		t.Setenv("PORT", "8080")
		assert.Equal(t, 8080, config.FromEnv().HTTPPort)
	})
	t.Run("HTTP_PORT wins over PORT", func(t *testing.T) {
		t.Setenv("PORT", "8080")
		t.Setenv("HTTP_PORT", "9090")
		assert.Equal(t, 9090, config.FromEnv().HTTPPort)
	})
}

func TestEnvBool(t *testing.T) {
	assert.False(t, config.EnvBool("AUTHORITY_MISSING_VAR", false))
	assert.True(t, config.EnvBool("AUTHORITY_MISSING_VAR", true))
	t.Setenv("AUTHORITY_FLAG", "true")
	assert.True(t, config.EnvBool("AUTHORITY_FLAG", false))
	t.Setenv("AUTHORITY_FLAG", "0")
	assert.False(t, config.EnvBool("AUTHORITY_FLAG", true))
	t.Setenv("AUTHORITY_FLAG", "garbage")
	assert.True(t, config.EnvBool("AUTHORITY_FLAG", true), "unparseable falls back")
}

func TestEnv(t *testing.T) {
	assert.Equal(t, "fallback", config.Env("AUTHORITY_MISSING_VAR", "fallback"))
	t.Setenv("AUTHORITY_SET", "value")
	assert.Equal(t, "value", config.Env("AUTHORITY_SET", "fallback"))
	t.Setenv("AUTHORITY_SET", "")
	assert.Equal(t, "fallback", config.Env("AUTHORITY_SET", "fallback"), "empty treated as unset")
}
