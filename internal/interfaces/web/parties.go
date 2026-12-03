package web

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/invopop/gobl.authority/internal/domain"
)

// handleParty serves the public record of a listed subject at
// /parties/<address>: its address, attestor, and the name and tax ID
// it asked to have listed. It answers 404 for an address that is not
// registered, not listed, or withdrawn.
func handleParty(s *domain.Setup, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		address := r.PathValue("address")
		rec, err := s.Registrations().Find(r.Context(), address)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			log.Error("party.lookup_failed", "address", address, "error", err.Error())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		out := domain.PartyRecord(rec)
		if out == nil {
			log.Info("party.lookup", "address", address, "found", false)
			http.Error(w, "party not found", http.StatusNotFound)
			return
		}
		body, err := json.Marshal(out)
		if err != nil {
			log.Error("party.encode_failed", "address", address, "error", err.Error())
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		log.Info("party.lookup", "address", address, "found", true)
		writeJSON(w, http.StatusOK, body)
	}
}
