package acmeserver

import (
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/fzoli/acme-middleware/internal/dbq"
	"github.com/fzoli/acme-middleware/internal/store"
)

// Signature algorithms accepted from ACME clients (RFC 8555 section 6.2).
var accountAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA}

const maxBody = 64 << 10

// signedRequest is a verified JWS request.
type signedRequest struct {
	payload []byte
	// jwk is set for requests signed with an embedded key (newAccount).
	jwk *jose.JSONWebKey
	// account is set for requests signed with a key id.
	account *dbq.AcmeAccount
}

func (r *signedRequest) postAsGet() bool { return len(r.payload) == 0 }

// verify parses and checks a JWS request: flattened JSON, one signature, protected url and nonce, and
// either an embedded jwk (only when allowJWK) or the kid of a valid account. The nonce is recorded as
// used only after the signature checked out: nothing before it writes to the database.
func (s *Server) verify(ctx context.Context, r *http.Request, allowJWK bool) (*signedRequest, *Problem) {
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/jose+json" {
		return nil, malformed("Content-Type must be application/jose+json")
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBody))
	if err != nil {
		return nil, malformed("reading body: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(body)), "{") {
		return nil, malformed("JWS must use the flattened JSON serialization")
	}
	jws, err := jose.ParseSignedJSON(string(body), accountAlgs)
	if err != nil {
		if strings.Contains(err.Error(), "algorithm") {
			return nil, problem(http.StatusBadRequest, "badSignatureAlgorithm", "%v", err)
		}
		return nil, malformed("parsing JWS: %v", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, malformed("JWS must have exactly one signature")
	}
	sig := jws.Signatures[0]
	if sig.Unprotected.KeyID != "" || sig.Unprotected.JSONWebKey != nil || sig.Unprotected.Nonce != "" ||
		len(sig.Unprotected.ExtraHeaders) > 0 {
		return nil, malformed("JWS must not have unprotected headers")
	}
	h := sig.Protected

	if u, _ := h.ExtraHeaders[jose.HeaderKey("url")].(string); u != s.url(r, r.URL.Path) {
		return nil, unauthorized("JWS url header %q does not match the request URL", u)
	}
	nonceExpiry, ok := s.checkNonce(h.Nonce)
	if !ok {
		return nil, badNonce()
	}

	var req *signedRequest
	switch {
	case h.JSONWebKey != nil && h.KeyID != "":
		return nil, malformed("JWS must not have both jwk and kid")
	case h.JSONWebKey != nil:
		if !allowJWK {
			return nil, malformed("this resource requires a kid, not an embedded jwk")
		}
		if !h.JSONWebKey.Valid() || !h.JSONWebKey.IsPublic() {
			return nil, malformed("invalid jwk")
		}
		payload, err := jws.Verify(h.JSONWebKey)
		if err != nil {
			return nil, malformed("JWS verification failed")
		}
		req = &signedRequest{payload: payload, jwk: h.JSONWebKey}
	case h.KeyID != "":
		acc, p := s.accountByKID(ctx, r, h.KeyID)
		if p != nil {
			return nil, p
		}
		var key jose.JSONWebKey
		if err := key.UnmarshalJSON([]byte(acc.Jwk)); err != nil {
			return nil, serverInternal("stored account key is invalid")
		}
		payload, err := jws.Verify(&key)
		if err != nil {
			return nil, malformed("JWS verification failed")
		}
		req = &signedRequest{payload: payload, account: acc}
	default:
		return nil, malformed("JWS needs a jwk or a kid")
	}

	if n, err := s.store.ConsumeNonce(ctx, dbq.ConsumeNonceParams{Nonce: h.Nonce, ExpiresAt: store.TS(nonceExpiry)}); err != nil {
		return nil, serverInternal("nonce check failed")
	} else if n != 1 {
		return nil, badNonce()
	}
	return req, nil
}

func (s *Server) accountByKID(ctx context.Context, r *http.Request, kid string) (*dbq.AcmeAccount, *Problem) {
	prefix := s.url(r, "/acme/account/")
	if !strings.HasPrefix(kid, prefix) {
		return nil, problem(http.StatusBadRequest, "accountDoesNotExist", "unknown account %q", kid)
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(kid, prefix), 10, 64)
	if err != nil {
		return nil, problem(http.StatusBadRequest, "accountDoesNotExist", "unknown account %q", kid)
	}
	acc, err := s.store.GetAccount(ctx, id)
	if err != nil {
		if store.IsNotFound(err) {
			return nil, problem(http.StatusBadRequest, "accountDoesNotExist", "unknown account %q", kid)
		}
		return nil, serverInternal("account lookup failed")
	}
	if acc.Status != "valid" {
		return nil, unauthorized("account is %s", acc.Status)
	}
	return &acc, nil
}

// verifyEAB checks an external account binding (RFC 8555 section 7.3.4): an HS256 JWS over the account
// key, by the configured key id and HMAC key, for the newAccount URL.
func (s *Server) verifyEAB(r *http.Request, raw json.RawMessage, accountKey *jose.JSONWebKey) *Problem {
	if len(raw) == 0 || string(raw) == "null" {
		return problem(http.StatusUnauthorized, "externalAccountRequired", "an external account binding is required")
	}
	jws, err := jose.ParseSignedJSON(string(raw), []jose.SignatureAlgorithm{jose.HS256, jose.HS384, jose.HS512})
	if err != nil || len(jws.Signatures) != 1 {
		return malformed("invalid externalAccountBinding")
	}
	h := jws.Signatures[0].Protected
	if h.KeyID != s.cfg.EAB.KID {
		return unauthorized("unknown external account key id")
	}
	if u, _ := h.ExtraHeaders[jose.HeaderKey("url")].(string); u != s.url(r, "/acme/new-account") {
		return unauthorized("externalAccountBinding url mismatch")
	}
	if h.Nonce != "" {
		return malformed("externalAccountBinding must not have a nonce")
	}
	payload, err := jws.Verify(s.cfg.EAB.Key)
	if err != nil {
		return unauthorized("externalAccountBinding signature is invalid")
	}
	var bound jose.JSONWebKey
	if err := bound.UnmarshalJSON(payload); err != nil {
		return malformed("externalAccountBinding payload is not a JWK")
	}
	if thumb(&bound) != thumb(accountKey) {
		return unauthorized("externalAccountBinding is for a different account key")
	}
	return nil
}

func thumb(k *jose.JSONWebKey) string {
	t, err := k.Thumbprint(crypto.SHA256)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(t)
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
