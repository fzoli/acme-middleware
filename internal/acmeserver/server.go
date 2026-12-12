// Package acmeserver is the ACME server (RFC 8555) side of the middleware.
//
// Clients (Traefik, certbot, lego) use it as a custom CA. Authorizations are created already valid,
// so a new order is "ready" at once and the client skips the challenges. Authentication and
// authorization come from the CSR at finalize: it must be signed by a registered key and request
// exactly the names registered for it, or (accounts created with the external account binding only)
// request exactly the names of a registered name set, with any key. The certificate itself comes from
// the cache (issuer).
//
// All state (accounts, orders, nonces) is in Postgres, so any instance can answer any request.
package acmeserver

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fzoli/acme-middleware/internal/dbq"
	"github.com/fzoli/acme-middleware/internal/issuer"
	"github.com/fzoli/acme-middleware/internal/metrics"
	"github.com/fzoli/acme-middleware/internal/registry"
	"github.com/fzoli/acme-middleware/internal/store"
)

// EAB is the optional API key: an external account binding key id and HMAC key.
type EAB struct {
	KID string
	Key []byte
}

// Config of the ACME server.
type Config struct {
	// BaseURL is the public URL (scheme://host[:port]) of the middleware. Empty: derived from each
	// request (Host, X-Forwarded-Proto / TLS).
	BaseURL string
	// EAB is the external account key. Accounts created with it are authenticated: they may use name
	// sets (registered names without a fixed key).
	EAB *EAB
	// EABRequired refuses new accounts without the external account binding (when EAB is set).
	EABRequired   bool
	OrderLifetime time.Duration
	NonceLifetime time.Duration
	// NonceKey authenticates the stateless anti-replay nonces (nonce.go). Instances sharing the database
	// need the same key. Empty: a random key (single instance only).
	NonceKey []byte
	// ProcessingRetryAfter is the Retry-After sent while an order is processing.
	ProcessingRetryAfter time.Duration
}

// Server serves the /acme/ endpoints.
type Server struct {
	cfg     Config
	store   *store.Store
	issuer  *issuer.Service
	reg     *registry.Holder
	metrics *metrics.Metrics
	log     *slog.Logger
}

// New creates the ACME server.
func New(cfg Config, st *store.Store, iss *issuer.Service, reg *registry.Holder, m *metrics.Metrics, log *slog.Logger) *Server {
	if cfg.OrderLifetime == 0 {
		cfg.OrderLifetime = 7 * 24 * time.Hour
	}
	if cfg.NonceLifetime == 0 {
		cfg.NonceLifetime = time.Hour
	}
	if cfg.ProcessingRetryAfter == 0 {
		cfg.ProcessingRetryAfter = 5 * time.Second
	}
	if len(cfg.NonceKey) == 0 {
		cfg.NonceKey = make([]byte, 32)
		_, _ = rand.Read(cfg.NonceKey)
	}
	cfg.BaseURL = strings.TrimSuffix(cfg.BaseURL, "/")
	return &Server{cfg: cfg, store: st, issuer: iss, reg: reg, metrics: m, log: log}
}

// Register adds the ACME routes to mux. Keep metrics.ACMEEndpoints in step with the paths.
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /acme/directory", s.wrap(s.directory))
	mux.HandleFunc("HEAD /acme/new-nonce", s.wrap(s.newNonceHandler))
	mux.HandleFunc("GET /acme/new-nonce", s.wrap(s.newNonceHandler))
	mux.HandleFunc("POST /acme/new-account", s.wrap(s.newAccount))
	mux.HandleFunc("POST /acme/account/{id}", s.wrap(s.account))
	mux.HandleFunc("POST /acme/new-order", s.wrap(s.newOrder))
	mux.HandleFunc("POST /acme/order/{id}", s.wrap(s.order))
	mux.HandleFunc("POST /acme/authz/{order}/{idx}", s.wrap(s.authz))
	mux.HandleFunc("POST /acme/chall/{order}/{idx}", s.wrap(s.challenge))
	mux.HandleFunc("POST /acme/finalize/{id}", s.wrap(s.finalize))
	mux.HandleFunc("POST /acme/cert/{id}", s.wrap(s.certificate))
	mux.HandleFunc("GET /acme/renewal-info/{id}", s.wrap(s.renewalInfo))
	mux.HandleFunc("POST /acme/revoke-cert", s.wrap(s.unsupported))
	mux.HandleFunc("POST /acme/key-change", s.wrap(s.unsupported))
}

type handler func(w http.ResponseWriter, r *http.Request) *Problem

// wrap adds the headers every ACME response carries (a fresh nonce, no caching, index link) and turns
// a returned problem into a problem document, counted in acme_middleware_acme_problems_total.
func (s *Server) wrap(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Add("Link", fmt.Sprintf("<%s>;rel=\"index\"", s.url(r, "/acme/directory")))
		// The directory and renewalInfo need no nonce (fetched unauthenticated, with GET).
		if r.URL.Path != "/acme/directory" && !strings.HasPrefix(r.URL.Path, "/acme/renewal-info/") {
			w.Header().Set("Replay-Nonce", s.newNonce())
		}
		if p := h(w, r); p != nil {
			_, endpoint, _ := strings.Cut(r.Pattern, " ")
			s.metrics.ACMEProblems.WithLabelValues(endpoint, strings.TrimPrefix(p.Type, errNS)).Inc()
			if p.Status >= 500 {
				s.log.Error("acme request failed", "path", r.URL.Path, "problem", p.Type, "detail", p.Detail, "remote", remoteAddr(r))
			} else {
				s.log.Info("acme request refused", "path", r.URL.Path, "problem", p.Type, "detail", p.Detail, "remote", remoteAddr(r))
			}
			writeProblem(w, p)
		}
	}
}

// url builds an absolute URL of a path.
func (s *Server) url(r *http.Request, path string) string {
	if s.cfg.BaseURL != "" {
		return s.cfg.BaseURL + path
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		scheme = strings.TrimSpace(strings.Split(p, ",")[0])
	}
	return scheme + "://" + r.Host + path
}

func (s *Server) directory(w http.ResponseWriter, r *http.Request) *Problem {
	writeJSON(w, http.StatusOK, map[string]any{
		"newNonce":   s.url(r, "/acme/new-nonce"),
		"newAccount": s.url(r, "/acme/new-account"),
		"newOrder":   s.url(r, "/acme/new-order"),
		"revokeCert": s.url(r, "/acme/revoke-cert"),
		"keyChange":  s.url(r, "/acme/key-change"),
		// RFC 9773: clients learn when to renew; the window follows the middleware's own renewal.
		"renewalInfo": s.url(r, "/acme/renewal-info"),
		"meta": map[string]any{
			"externalAccountRequired": s.cfg.EAB != nil && s.cfg.EABRequired,
		},
	})
	return nil
}

func (s *Server) newNonceHandler(w http.ResponseWriter, r *http.Request) *Problem {
	if r.Method == http.MethodGet {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	return nil
}

func (s *Server) unsupported(_ http.ResponseWriter, _ *http.Request) *Problem {
	return unauthorized("not supported by this server")
}

// --- accounts ---

type accountObject struct {
	Status  string   `json:"status"`
	Contact []string `json:"contact,omitempty"`
}

func (s *Server) newAccount(w http.ResponseWriter, r *http.Request) *Problem {
	ctx := r.Context()
	req, p := s.verify(ctx, r, true)
	if p != nil {
		return p
	}
	if req.jwk == nil {
		return malformed("newAccount must be signed with an embedded jwk")
	}
	var body struct {
		Contact                []string        `json:"contact"`
		TermsOfServiceAgreed   bool            `json:"termsOfServiceAgreed"`
		OnlyReturnExisting     bool            `json:"onlyReturnExisting"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil {
		return malformed("invalid newAccount payload: %v", err)
	}
	tp := thumb(req.jwk)
	if tp == "" {
		return malformed("cannot compute the jwk thumbprint")
	}
	// A sent binding is always checked; a valid one marks the account authenticated. A missing one is
	// refused only when a new account is created and the binding is required (lookups of an existing
	// account, e.g. onlyReturnExisting, carry none).
	var eabKID *string
	hasEAB := len(body.ExternalAccountBinding) > 0 && string(body.ExternalAccountBinding) != "null"
	if s.cfg.EAB != nil && hasEAB {
		if p := s.verifyEAB(r, body.ExternalAccountBinding, req.jwk); p != nil {
			return p
		}
		eabKID = &s.cfg.EAB.KID
	}
	acc, err := s.store.GetAccountByThumbprint(ctx, tp)
	if err == nil {
		if eabKID != nil && acc.EabKid == nil {
			// An account created without EAB, registering again with it: bind it now.
			if err := s.store.SetAccountEAB(ctx, dbq.SetAccountEABParams{ID: acc.ID, EabKid: eabKID}); err != nil {
				return serverInternal("binding account failed")
			}
			s.metrics.AccountsBound.Inc()
			s.log.Info("acme account bound to the external account key", "account", acc.ID, "remote", remoteAddr(r))
		}
		w.Header().Set("Location", s.accountURL(r, acc.ID))
		writeJSON(w, http.StatusOK, accountObject{Status: acc.Status})
		return nil
	}
	if !store.IsNotFound(err) {
		return serverInternal("account lookup failed")
	}
	if body.OnlyReturnExisting {
		return problem(http.StatusBadRequest, "accountDoesNotExist", "no account for this key")
	}
	if s.cfg.EAB != nil && s.cfg.EABRequired && eabKID == nil {
		return problem(http.StatusUnauthorized, "externalAccountRequired", "an external account binding is required")
	}
	// The contact is accepted and ignored: the middleware sends no notices to its clients.
	jwkJSON, err := req.jwk.MarshalJSON()
	if err != nil {
		return serverInternal("encoding jwk")
	}
	acc, err = s.store.InsertAccount(ctx, dbq.InsertAccountParams{Thumbprint: tp, Jwk: string(jwkJSON), EabKid: eabKID})
	if err != nil {
		return serverInternal("creating account failed")
	}
	s.metrics.AccountsCreated.WithLabelValues(strconv.FormatBool(eabKID != nil)).Inc()
	s.log.Info("acme account created", "account", acc.ID, "eab", eabKID != nil, "remote", remoteAddr(r))
	w.Header().Set("Location", s.accountURL(r, acc.ID))
	writeJSON(w, http.StatusCreated, accountObject{Status: acc.Status})
	return nil
}

func (s *Server) account(w http.ResponseWriter, r *http.Request) *Problem {
	ctx := r.Context()
	req, p := s.verify(ctx, r, false)
	if p != nil {
		return p
	}
	if s.accountURL(r, req.account.ID) != s.url(r, r.URL.Path) {
		return unauthorized("account mismatch")
	}
	if !req.postAsGet() {
		var body struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(req.payload, &body); err != nil {
			return malformed("invalid account update: %v", err)
		}
		if body.Status == "deactivated" {
			if err := s.store.DeactivateAccount(ctx, req.account.ID); err != nil {
				return serverInternal("deactivating account failed")
			}
			req.account.Status = "deactivated"
		}
	}
	writeJSON(w, http.StatusOK, accountObject{Status: req.account.Status})
	return nil
}

func (s *Server) accountURL(r *http.Request, id int64) string {
	return s.url(r, "/acme/account/"+strconv.FormatInt(id, 10))
}

// --- orders ---

type identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type orderObject struct {
	Status         string       `json:"status"`
	Expires        string       `json:"expires"`
	Identifiers    []identifier `json:"identifiers"`
	Authorizations []string     `json:"authorizations"`
	Finalize       string       `json:"finalize"`
	Certificate    string       `json:"certificate,omitempty"`
	Error          *Problem     `json:"error,omitempty"`
}

func (s *Server) newOrder(w http.ResponseWriter, r *http.Request) *Problem {
	ctx := r.Context()
	req, p := s.verify(ctx, r, false)
	if p != nil {
		return p
	}
	var body struct {
		Identifiers []identifier `json:"identifiers"`
		NotBefore   string       `json:"notBefore"`
		NotAfter    string       `json:"notAfter"`
		Replaces    string       `json:"replaces"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil {
		return malformed("invalid newOrder payload: %v", err)
	}
	if body.NotBefore != "" || body.NotAfter != "" {
		return malformed("notBefore and notAfter are not supported")
	}
	if len(body.Identifiers) == 0 {
		return malformed("no identifiers")
	}
	var names []string
	for _, id := range body.Identifiers {
		if id.Type != "dns" {
			return problem(http.StatusBadRequest, "unsupportedIdentifier", "identifier type %q is not supported", id.Type)
		}
		names = append(names, id.Value)
	}
	names = registry.NormalizeNames(names)
	if reg := s.reg.Get(); !reg.Allows(names, authenticated(req.account)) {
		if reg.Allows(names, true) {
			return unauthorized("names %s: %v", strings.Join(names, ","), registry.ErrNotAuthenticated)
		}
		return problem(http.StatusBadRequest, "rejectedIdentifier", "names %s are not registered", strings.Join(names, ","))
	}
	o, err := s.store.InsertOrder(ctx, dbq.InsertOrderParams{
		ID:          randomID(),
		AccountID:   req.account.ID,
		Identifiers: names,
		Status:      "ready",
		ExpiresAt:   store.TS(time.Now().Add(s.cfg.OrderLifetime)),
	})
	if err != nil {
		return serverInternal("creating order failed")
	}
	w.Header().Set("Location", s.url(r, "/acme/order/"+o.ID))
	writeJSON(w, http.StatusCreated, s.orderObject(r, &o))
	return nil
}

func (s *Server) orderObject(r *http.Request, o *dbq.AcmeOrder) orderObject {
	obj := orderObject{
		Status:   o.Status,
		Expires:  o.ExpiresAt.Time.UTC().Format(time.RFC3339),
		Finalize: s.url(r, "/acme/finalize/"+o.ID),
	}
	for i, n := range o.Identifiers {
		obj.Identifiers = append(obj.Identifiers, identifier{Type: "dns", Value: n})
		obj.Authorizations = append(obj.Authorizations, s.url(r, fmt.Sprintf("/acme/authz/%s/%d", o.ID, i)))
	}
	if o.Status == "valid" && o.CertificateID != nil {
		obj.Certificate = s.url(r, "/acme/cert/"+strconv.FormatInt(*o.CertificateID, 10))
	}
	if o.Error != nil {
		var p Problem
		if json.Unmarshal([]byte(*o.Error), &p) == nil {
			obj.Error = &p
		}
	}
	return obj
}

// ownedOrder loads an order of the requesting account.
func (s *Server) ownedOrder(ctx context.Context, req *signedRequest, id string) (*dbq.AcmeOrder, *Problem) {
	o, err := s.store.GetOrder(ctx, id)
	if err != nil {
		if store.IsNotFound(err) {
			return nil, notFound()
		}
		return nil, serverInternal("order lookup failed")
	}
	if o.AccountID != req.account.ID {
		return nil, unauthorized("order belongs to another account")
	}
	return &o, nil
}

func (s *Server) order(w http.ResponseWriter, r *http.Request) *Problem {
	ctx := r.Context()
	req, p := s.verify(ctx, r, false)
	if p != nil {
		return p
	}
	o, p := s.ownedOrder(ctx, req, r.PathValue("id"))
	if p != nil {
		return p
	}
	o, p = s.advance(r, o, req.account)
	if p != nil {
		return p
	}
	s.writeOrder(w, r, o)
	return nil
}

// authenticated reports whether the account was created with the external account binding.
func authenticated(acc *dbq.AcmeAccount) bool { return acc != nil && acc.EabKid != nil }

func (s *Server) writeOrder(w http.ResponseWriter, r *http.Request, o *dbq.AcmeOrder) {
	if o.Status == "processing" {
		w.Header().Set("Retry-After", strconv.Itoa(int(s.cfg.ProcessingRetryAfter.Seconds())))
	}
	w.Header().Set("Location", s.url(r, "/acme/order/"+o.ID))
	writeJSON(w, http.StatusOK, s.orderObject(r, o))
}

// advance moves a processing order forward from the cache: valid when a certificate is there, invalid
// when the issuance started for it failed. Otherwise it stays processing and the client keeps polling.
func (s *Server) advance(r *http.Request, o *dbq.AcmeOrder, acc *dbq.AcmeAccount) (*dbq.AcmeOrder, *Problem) {
	if o.Status != "processing" || o.KeyID == nil {
		return o, nil
	}
	ctx := r.Context()
	e, p := s.orderEntry(o, acc)
	if p != nil {
		return s.fail(ctx, o, p)
	}
	cert, failure, err := s.issuer.Peek(ctx, e, o.FinalizedAt.Time)
	if err != nil {
		return nil, serverInternal("certificate lookup failed")
	}
	switch {
	case cert != nil:
		done, err := s.store.CompleteOrder(ctx, dbq.CompleteOrderParams{ID: o.ID, CertificateID: &cert.ID})
		if err != nil {
			if store.IsNotFound(err) { // completed concurrently
				return s.reload(ctx, o.ID)
			}
			return nil, serverInternal("completing order failed")
		}
		s.issuer.LogServe(ctx, "acme", "served", e.KeyID, cert.ID, remoteAddr(r), "")
		return &done, nil
	case failure != nil && rateLimited(failure):
		s.issuer.LogServe(ctx, "acme", "rate_limited", e.KeyID, 0, remoteAddr(r), failure.Error())
		return s.fail(ctx, o, problem(http.StatusTooManyRequests, "rateLimited", "%s", failure.Error()))
	case failure != nil:
		s.issuer.LogServe(ctx, "acme", "issuance_failed", e.KeyID, 0, remoteAddr(r), failure.Error())
		return s.fail(ctx, o, serverInternal("%s", failure.Error()))
	}
	return o, nil
}

func rateLimited(err error) bool {
	var ie *issuer.IssueError
	return errors.As(err, &ie) && ie.RateLimited
}

// orderEntry is the registry entry a processing order is issued for, checked again against the current
// registry: a registered key by its id, a name set order by its stored CSR.
func (s *Server) orderEntry(o *dbq.AcmeOrder, acc *dbq.AcmeAccount) (*registry.Entry, *Problem) {
	if o.Csr == nil {
		if e, ok := s.reg.Get().ByKeyID(*o.KeyID); ok {
			return e, nil
		}
		return nil, unauthorized("the key is no longer registered")
	}
	csr, err := x509.ParseCertificateRequest(o.Csr)
	if err != nil {
		return nil, serverInternal("stored CSR is invalid")
	}
	e, err := s.reg.Get().Match(csr, authenticated(acc))
	if err != nil {
		return nil, unauthorized("%v", err)
	}
	return e, nil
}

func (s *Server) fail(ctx context.Context, o *dbq.AcmeOrder, p *Problem) (*dbq.AcmeOrder, *Problem) {
	b, _ := json.Marshal(p)
	msg := string(b)
	failed, err := s.store.FailOrder(ctx, dbq.FailOrderParams{ID: o.ID, Error: &msg})
	if err != nil {
		if store.IsNotFound(err) {
			return s.reload(ctx, o.ID)
		}
		return nil, serverInternal("failing order failed")
	}
	return &failed, nil
}

func (s *Server) reload(ctx context.Context, id string) (*dbq.AcmeOrder, *Problem) {
	o, err := s.store.GetOrder(ctx, id)
	if err != nil {
		return nil, serverInternal("order lookup failed")
	}
	return &o, nil
}

func (s *Server) finalize(w http.ResponseWriter, r *http.Request) *Problem {
	ctx := r.Context()
	req, p := s.verify(ctx, r, false)
	if p != nil {
		return p
	}
	o, p := s.ownedOrder(ctx, req, r.PathValue("id"))
	if p != nil {
		return p
	}
	if o.Status != "ready" {
		return problem(http.StatusForbidden, "orderNotReady", "order is %s", o.Status)
	}
	if time.Now().After(o.ExpiresAt.Time) {
		return problem(http.StatusForbidden, "orderNotReady", "order expired")
	}
	var body struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil {
		return malformed("invalid finalize payload: %v", err)
	}
	der, err := base64.RawURLEncoding.DecodeString(body.CSR)
	if err != nil {
		return problem(http.StatusBadRequest, "badCSR", "csr is not base64url")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return problem(http.StatusBadRequest, "badCSR", "cannot parse CSR: %v", err)
	}
	e, err := s.reg.Get().Match(csr, authenticated(req.account))
	if err != nil {
		s.issuer.LogServe(ctx, "acme", "refused", "", 0, remoteAddr(r), err.Error())
		if errors.Is(err, registry.ErrSANMismatch) || errors.Is(err, registry.ErrUnsupported) {
			return problem(http.StatusBadRequest, "badCSR", "%v", err)
		}
		return unauthorized("%v", err)
	}
	if !slices.Equal(e.SANs, o.Identifiers) {
		return problem(http.StatusBadRequest, "badCSR", "CSR names differ from the order identifiers")
	}
	var keep []byte
	if e.Dynamic {
		keep = der // the key is not registered: the order keeps the CSR for the issuance
	}
	fin, err := s.store.FinalizeOrder(ctx, dbq.FinalizeOrderParams{ID: o.ID, KeyID: &e.KeyID, Csr: keep})
	if err != nil {
		if store.IsNotFound(err) {
			return problem(http.StatusForbidden, "orderNotReady", "order is no longer ready")
		}
		return serverInternal("finalizing order failed")
	}
	o, p = s.advance(r, &fin, req.account)
	if p != nil {
		return p
	}
	if o.Status == "processing" {
		s.log.Info("acme order waiting for issuance", "order", o.ID, "key", e.ShortKeyID(), "name_set", e.Dynamic)
	}
	s.writeOrder(w, r, o)
	return nil
}

// --- authorizations and challenges (always valid) ---

type challengeObject struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Status    string `json:"status"`
	Token     string `json:"token"`
	Validated string `json:"validated,omitempty"`
}

type authzObject struct {
	Identifier identifier        `json:"identifier"`
	Status     string            `json:"status"`
	Expires    string            `json:"expires"`
	Challenges []challengeObject `json:"challenges"`
	Wildcard   bool              `json:"wildcard,omitempty"`
}

func (s *Server) authzParts(w http.ResponseWriter, r *http.Request) (*dbq.AcmeOrder, int, *Problem) {
	ctx := r.Context()
	req, p := s.verify(ctx, r, false)
	if p != nil {
		return nil, 0, p
	}
	o, p := s.ownedOrder(ctx, req, r.PathValue("order"))
	if p != nil {
		return nil, 0, p
	}
	idx, err := strconv.Atoi(r.PathValue("idx"))
	if err != nil || idx < 0 || idx >= len(o.Identifiers) {
		return nil, 0, notFound()
	}
	return o, idx, nil
}

func (s *Server) challengeObject(r *http.Request, o *dbq.AcmeOrder, idx int) challengeObject {
	return challengeObject{
		Type:      "dns-01",
		URL:       s.url(r, fmt.Sprintf("/acme/chall/%s/%d", o.ID, idx)),
		Status:    "valid",
		Token:     base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%s-%d", o.ID, idx))),
		Validated: o.CreatedAt.Time.UTC().Format(time.RFC3339),
	}
}

func (s *Server) authz(w http.ResponseWriter, r *http.Request) *Problem {
	o, idx, p := s.authzParts(w, r)
	if p != nil {
		return p
	}
	name := o.Identifiers[idx]
	obj := authzObject{
		Identifier: identifier{Type: "dns", Value: strings.TrimPrefix(name, "*.")},
		Status:     "valid",
		Expires:    o.ExpiresAt.Time.UTC().Format(time.RFC3339),
		Challenges: []challengeObject{s.challengeObject(r, o, idx)},
		Wildcard:   strings.HasPrefix(name, "*."),
	}
	writeJSON(w, http.StatusOK, obj)
	return nil
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) *Problem {
	o, idx, p := s.authzParts(w, r)
	if p != nil {
		return p
	}
	w.Header().Add("Link", fmt.Sprintf("<%s>;rel=\"up\"", s.url(r, fmt.Sprintf("/acme/authz/%s/%d", o.ID, idx))))
	writeJSON(w, http.StatusOK, s.challengeObject(r, o, idx))
	return nil
}

// --- certificate download ---

func (s *Server) certificate(w http.ResponseWriter, r *http.Request) *Problem {
	ctx := r.Context()
	req, p := s.verify(ctx, r, false)
	if p != nil {
		return p
	}
	if !req.postAsGet() {
		return malformed("certificate download must be POST-as-GET")
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return notFound()
	}
	// Certificates are public (CT logs); any valid account may download them.
	c, err := s.store.GetCertificate(ctx, id)
	if err != nil {
		if store.IsNotFound(err) {
			return notFound()
		}
		return serverInternal("certificate lookup failed")
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(c.ChainPem))
	return nil
}

// renewalInfo answers RFC 9773 renewal information for a certificate the middleware issued
// (unauthenticated GET; certificates are public). The window is the middleware's own
// (issuer.ClientRenewalWindow), not the upstream CA's: a client renewing inside it gets the certificate
// the middleware already renewed. Reads only, writes nothing.
func (s *Server) renewalInfo(w http.ResponseWriter, r *http.Request) *Problem {
	win, err := s.issuer.ClientRenewalWindow(r.Context(), r.PathValue("id"))
	if errors.Is(err, issuer.ErrUnknownCertificate) {
		return problem(http.StatusNotFound, "malformed", "no renewal information for this certificate")
	}
	if err != nil {
		return serverInternal("renewal information lookup failed")
	}
	body := map[string]any{"suggestedWindow": map[string]string{
		"start": win.Start.UTC().Format(time.RFC3339),
		"end":   win.End.UTC().Format(time.RFC3339),
	}}
	if win.ExplanationURL != "" {
		body["explanationURL"] = win.ExplanationURL
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(issuer.ClientARIRetry.Seconds())))
	writeJSON(w, http.StatusOK, body)
	return nil
}

func remoteAddr(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	return r.RemoteAddr
}

// RemoteAddr is the client address (first X-Forwarded-For hop when behind a proxy).
func RemoteAddr(r *http.Request) string { return remoteAddr(r) }
