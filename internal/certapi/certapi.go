// Package certapi is the plain HTTP entry point: POST /cert with a PEM CSR, answered with the PEM chain.
//
// It runs the same checks as the ACME finalize (signature, registered key, exact SAN set; name sets only
// with the API key) and waits for the issuance when no valid certificate is cached. Used by deploy
// tooling (ansible) and simple wrappers.
package certapi

import (
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fzoli/acme-middleware/internal/acmeserver"
	"github.com/fzoli/acme-middleware/internal/issuer"
	"github.com/fzoli/acme-middleware/internal/registry"
)

// Handler serves POST /cert.
type Handler struct {
	Issuer *issuer.Service
	Reg    *registry.Holder
	// APIKey is checked when sent as "Authorization: Bearer <key>"; a request with it is authenticated
	// (may use name sets). With APIKeyRequired a request without it is refused.
	APIKey         string
	APIKeyRequired bool
	Log            *slog.Logger
}

// Register adds the route.
func (h *Handler) Register(mux *http.ServeMux) { mux.Handle("POST /cert", h) }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	remote := acmeserver.RemoteAddr(r)
	authenticated := false
	if h.APIKey != "" {
		header := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(header, "Bearer ")
		switch {
		case ok && subtle.ConstantTimeCompare([]byte(token), []byte(h.APIKey)) == 1:
			authenticated = true
		case header != "" || h.APIKeyRequired:
			// Counted and logged, not written to the serving log: unauthenticated requests never write
			// to the database.
			h.Issuer.CountRequest("cert", "unauthorized")
			h.Log.Info("certificate request unauthorized", "remote", remote, "authorization", header != "")
			http.Error(w, "missing or wrong API key", http.StatusUnauthorized)
			return
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		h.Issuer.LogServe(ctx, "cert", "bad_request", "", 0, remote, "reading body: "+err.Error())
		http.Error(w, "reading body: "+err.Error(), http.StatusBadRequest)
		return
	}
	csr, err := registry.ParseCSRPEM(body)
	if err != nil {
		h.Issuer.LogServe(ctx, "cert", "bad_request", "", 0, remote, "body must be a PEM CSR: "+err.Error())
		http.Error(w, "body must be a PEM CSR: "+err.Error(), http.StatusBadRequest)
		return
	}
	e, err := h.Reg.Get().Match(csr, authenticated)
	if err != nil {
		h.Issuer.LogServe(ctx, "cert", "refused", "", 0, remote, err.Error())
		h.Log.Info("certificate request refused", "remote", remote, "reason", err)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	c, err := h.Issuer.Get(ctx, e)
	if err != nil {
		var ie *issuer.IssueError
		switch {
		case errors.As(err, &ie) && ie.RateLimited:
			h.Issuer.LogServe(ctx, "cert", "rate_limited", e.KeyID, 0, remote, ie.Error())
			if wait := time.Until(ie.RetryAt); wait > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			}
			http.Error(w, ie.Error(), http.StatusTooManyRequests)
		case errors.As(err, &ie):
			h.Issuer.LogServe(ctx, "cert", "issuance_failed", e.KeyID, 0, remote, ie.Error())
			http.Error(w, ie.Error(), http.StatusBadGateway)
		case ctx.Err() != nil:
			// Client gave up; the issuance goes on in the background.
			h.Issuer.LogServe(ctx, "cert", "client_gone", e.KeyID, 0, remote, "")
		default:
			h.Issuer.LogServe(ctx, "cert", "error", e.KeyID, 0, remote, err.Error())
			h.Log.Error("certificate request failed", "key", e.ShortKeyID(), "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
		return
	}
	h.Issuer.LogServe(ctx, "cert", "served", e.KeyID, c.ID, remote, "")
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write([]byte(c.ChainPem))
}
