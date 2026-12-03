package web

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/invopop/gobl.authority/internal/domain"
)

// handleKey serves a single published key by kid.
func handleKey(s *domain.Setup, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		kid := r.PathValue("kid")
		key, err := s.Keys().Find(r.Context(), kid)
		if errors.Is(err, domain.ErrNotFound) {
			log.Info("keys.lookup", "kid", kid, "found", false)
			http.Error(w, "key not found", http.StatusNotFound)
			return
		}
		if err != nil {
			log.Error("keys.lookup_failed", "kid", kid, "error", err.Error())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		body, err := json.Marshal(key)
		if err != nil {
			log.Error("keys.lookup_failed", "kid", kid, "error", err.Error())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		log.Info("keys.lookup", "kid", kid, "found", true)
		writeJSON(w, http.StatusOK, body)
	}
}

// handleJWKS serves the published keys whose period has not ended as
// an RFC 7517 JWK Set.
func handleJWKS(s *domain.Setup, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		keys, err := s.Keys().Published(r.Context())
		if err != nil {
			log.Error("jwks.served_failed", "error", err.Error())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		body, err := json.Marshal(map[string]any{"keys": keys})
		if err != nil {
			log.Error("jwks.served_failed", "error", err.Error())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		log.Info("jwks.served", "count", len(keys))
		writeJSON(w, http.StatusOK, body)
	}
}
