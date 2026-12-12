// Package upstream is the ACME client towards the real CA (Let's Encrypt).
//
// It drives the order flow itself (on lego's low-level API) instead of lego's ObtainForCSR, so the order
// URL can be persisted as soon as the order exists and a restarted instance can resume it instead of
// opening a new order.
package upstream

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/challenge/resolver"

	"github.com/fzoli/acme-middleware/internal/pemutil"
	"github.com/fzoli/acme-middleware/internal/registry"
)

// Config of the upstream client.
type Config struct {
	DirectoryURL string
	// AccountKey signs every upstream request. It is a secret, never stored in the database.
	AccountKey crypto.Signer
	// Email is the optional account contact (incident / terms of service notices).
	Email string
	// Profile is the optional ACME certificate profile (draft-ietf-acme-profiles).
	Profile string
	// EABKID and EABHMAC are the optional external account binding of the upstream CA (RFC 8555
	// section 7.3.4; e.g. Google Trust Services, ZeroSSL): the key id and the base64url HMAC key. Used
	// only to create the account: an existing account of AccountKey is looked up without it, so a
	// single-use EAB secret may be expired or removed once the account exists.
	EABKID     string
	EABHMAC    string
	HTTPClient *http.Client
	UserAgent  string
	// DNSProvider writes the _acme-challenge TXT records (Route 53 in production). Unused with
	// dns-persist-01.
	DNSProvider challenge.Provider
	DNSOptions  []dns01.ChallengeOption
	// Challenge is the challenge type to solve: "dns-01" (default) or ChallengeDNSPersist01, which writes no
	// DNS and needs the TXT record of PersistRecordValue on every name (or a policy=wildcard ancestor).
	Challenge string
	// PersistIssuerDomainName is the issuer-domain-name of the dns-persist-01 records (e.g. "pki.goog");
	// empty: any the CA offers.
	PersistIssuerDomainName string
}

// Client is a registered upstream ACME account.
type Client struct {
	core       *api.Core
	prober     *resolver.Prober
	persist    *persistSolver
	profile    string
	accountURL string
}

// LoadAccountKey reads a PEM private key (PKCS#1, PKCS#8 or SEC 1).
func LoadAccountKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return certcrypto.ParsePEMPrivateKey(data)
}

// New connects to the CA directory and registers the account (or finds the existing one for the key).
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	core, err := api.New(cfg.HTTPClient, cfg.UserAgent, cfg.DirectoryURL, "", cfg.AccountKey)
	if err != nil {
		return nil, fmt.Errorf("upstream directory: %w", err)
	}
	acc, err := account(ctx, core, cfg)
	if err != nil {
		return nil, fmt.Errorf("upstream account: %w", err)
	}
	c := &Client{core: core, profile: cfg.Profile, accountURL: acc.Location}
	switch cfg.Challenge {
	case ChallengeDNSPersist01:
		// lego's own dns-persist-01 solver asks for the record on stdin: answered here instead.
		c.persist = newPersistSolver(core, acc.Location, cfg.PersistIssuerDomainName)
	case "", string(challenge.DNS01):
		solvers := resolver.NewSolversManager(core)
		if err := solvers.SetDNS01Provider(cfg.DNSProvider, cfg.DNSOptions...); err != nil {
			return nil, err
		}
		c.prober = resolver.NewProber(solvers)
	default:
		return nil, fmt.Errorf("unsupported challenge type %q", cfg.Challenge)
	}
	return c, nil
}

// account registers the upstream account of the key, or finds the existing one. With an external account
// binding the existing account is looked up first (onlyReturnExisting), and the binding is sent only to
// create a missing one.
func account(ctx context.Context, core *api.Core, cfg Config) (acme.ExtendedAccount, error) {
	req := acme.Account{TermsOfServiceAgreed: true, Contact: []string{}}
	if cfg.Email != "" {
		req.Contact = []string{"mailto:" + cfg.Email}
	}
	if cfg.EABKID == "" {
		return core.Accounts.New(ctx, req)
	}
	existing := req
	existing.OnlyReturnExisting = true
	acc, err := core.Accounts.New(ctx, existing)
	var pd *acme.ProblemDetails
	if err == nil || !errors.As(err, &pd) || pd.Type != acme.AccountDoesNotExistErrorType {
		return acc, err
	}
	return core.Accounts.NewEAB(ctx, req, cfg.EABKID, cfg.EABHMAC)
}

// AccountURL is the upstream account location.
func (c *Client) AccountURL() string { return c.accountURL }

// PersistIssuerDomainName is the issuer-domain-name dns-persist-01 records name (empty: dns-01, or any the CA
// offers).
func (c *Client) PersistIssuerDomainName() (issuer string, persist bool) {
	if c.persist == nil {
		return "", false
	}
	return c.persist.issuer, true
}

// SupportsARI reports whether the CA advertises a renewalInfo endpoint.
func (c *Client) SupportsARI() bool { return c.core.GetDirectory().RenewalInfo != "" }

// Request is one issuance for a registered CSR.
type Request struct {
	CSR *x509.CertificateRequest
	// ResumeOrderURL is an order left behind by an interrupted attempt; it is reused when still usable
	// (same names, not invalid, not finalized for another key). Otherwise a new order is opened.
	ResumeOrderURL string
	// ReplacesCertID is the ARI certificate id of the certificate this one replaces (RFC 9773 "replaces").
	ReplacesCertID string
	// OnOrder is called as soon as a new order exists (persist it for resuming; also when a stored order
	// was not usable), with the "replaces" value of the opened order: empty when the CA did not echo it,
	// or when lego dropped it and opened the order again without it (the CA answered "alreadyReplaced").
	OnOrder func(orderURL, replaces string) error
}

// Issue runs (or resumes) an order to completion and returns the PEM chain (leaf first).
//
// A resumed order may have been finalized for another key meanwhile: the CA hands a pending or ready order
// to every new-order of the same account and names (Let's Encrypt's order reuse), whatever the key, and the
// first finalize decides the key. Such an order is dropped and a new one opened.
func (c *Client) Issue(ctx context.Context, req Request) ([]byte, error) {
	names := certcrypto.ExtractDomainsCSR(req.CSR)

	if orderURL, order := c.resume(ctx, req.ResumeOrderURL, names); orderURL != "" {
		chain, err := c.complete(ctx, req, orderURL, order)
		if !errors.Is(err, errForeignKey) {
			return chain, err
		}
	}

	o, err := c.core.Orders.New(ctx, names, &api.OrderOptions{Profile: c.profile, ReplacesCertID: req.ReplacesCertID})
	if err != nil {
		return nil, &NewOrderError{Err: err}
	}
	if req.OnOrder != nil {
		if err := req.OnOrder(o.Location, o.Replaces); err != nil {
			return nil, err
		}
	}
	return c.complete(ctx, req, o.Location, o)
}

// errForeignKey: the order's certificate is for another public key than the CSR.
var errForeignKey = errors.New("the order's certificate has another public key than the CSR (order finalized for another key)")

// complete drives an order to "valid" and downloads its certificate, which must be for the CSR's key.
func (c *Client) complete(ctx context.Context, req Request, orderURL string, order acme.ExtendedOrder) ([]byte, error) {
	for {
		switch order.Status {
		case acme.StatusPending:
			if err := c.solve(ctx, order); err != nil {
				return nil, err
			}
		case acme.StatusReady:
			o, err := c.core.Orders.UpdateForCSR(ctx, order.Finalize, req.CSR.Raw)
			if err != nil {
				return nil, fmt.Errorf("finalize: %w", err)
			}
			order = o
			continue
		case acme.StatusProcessing:
			if err := sleep(ctx, clampRetry(order.RetryAfter)); err != nil {
				return nil, err
			}
		case acme.StatusValid:
			raw, err := c.core.Certificates.Get(ctx, order.Certificate, true)
			if err != nil {
				return nil, fmt.Errorf("download certificate: %w", err)
			}
			leaf, err := pemutil.Leaf(raw.Cert)
			if err != nil {
				return nil, fmt.Errorf("download certificate: %w", err)
			}
			if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, req.CSR.RawSubjectPublicKeyInfo) {
				return nil, errForeignKey
			}
			return raw.Cert, nil
		case acme.StatusInvalid:
			if err := order.Err(); err != nil {
				return nil, fmt.Errorf("order invalid: %w", err)
			}
			return nil, errors.New("order invalid")
		default:
			return nil, fmt.Errorf("unexpected order status %q", order.Status)
		}
		o, err := c.core.Orders.Get(ctx, orderURL)
		if err != nil {
			return nil, fmt.Errorf("poll order: %w", err)
		}
		// Right after the challenges the order may still read "pending" for a moment.
		if o.Status == acme.StatusPending && order.Status == acme.StatusPending {
			if err := sleep(ctx, clampRetry(o.RetryAfter)); err != nil {
				return nil, err
			}
			if o, err = c.core.Orders.Get(ctx, orderURL); err != nil {
				return nil, fmt.Errorf("poll order: %w", err)
			}
		}
		order = o
	}
}

// NewOrderError is a failure to open the upstream order: no order exists (nothing to resume).
type NewOrderError struct{ Err error }

func (e *NewOrderError) Error() string { return "new order: " + e.Err.Error() }
func (e *NewOrderError) Unwrap() error { return e.Err }

// ReplacesRejected reports whether the CA refused to open an order because of its "replaces" field (RFC
// 9773): the certificate was already replaced ("alreadyReplaced"), or the CA does not accept it for this
// order ("malformed"). The order can be opened again without "replaces".
func ReplacesRejected(err error) bool {
	var noe *NewOrderError
	var pd *acme.ProblemDetails
	if !errors.As(err, &noe) || !errors.As(err, &pd) {
		return false
	}
	return pd.Type == acme.AlreadyReplacedErrorType || pd.Type == acme.MalformedErrorType
}

// resume returns a stored order when it is still usable for the same names.
func (c *Client) resume(ctx context.Context, orderURL string, names []string) (string, acme.ExtendedOrder) {
	if orderURL == "" {
		return "", acme.ExtendedOrder{}
	}
	o, err := c.core.Orders.Get(ctx, orderURL)
	if err != nil || o.Status == acme.StatusInvalid {
		return "", acme.ExtendedOrder{}
	}
	var got []string
	for _, id := range o.Identifiers {
		got = append(got, id.Value)
	}
	if !slices.Equal(registry.NormalizeNames(got), registry.NormalizeNames(names)) {
		return "", acme.ExtendedOrder{}
	}
	return orderURL, o
}

func (c *Client) solve(ctx context.Context, order acme.ExtendedOrder) error {
	var authzs []acme.Authorization
	for _, u := range order.Authorizations {
		a, err := c.core.Authorizations.Get(ctx, u)
		if err != nil {
			return fmt.Errorf("authorization: %w", err)
		}
		authzs = append(authzs, a)
	}
	if c.persist != nil {
		if err := c.persist.solve(ctx, authzs); err != nil {
			return fmt.Errorf("challenge: %w", err)
		}
		return nil
	}
	if err := c.prober.Solve(ctx, authzs); err != nil {
		return fmt.Errorf("challenge: %w", err)
	}
	return nil
}

// RenewalInfo is the CA's suggested renewal window for a certificate (ARI, RFC 9773).
type RenewalInfo struct {
	Start, End     time.Time
	ExplanationURL string
	RetryAfter     time.Duration
}

// ErrNoARI means the CA does not offer renewal information.
var ErrNoARI = api.ErrNoARI

// GetRenewalInfo queries ARI for a leaf certificate.
func (c *Client) GetRenewalInfo(ctx context.Context, leaf *x509.Certificate) (*RenewalInfo, error) {
	id, err := api.MakeARICertID(leaf)
	if err != nil {
		return nil, err
	}
	info, err := c.core.Certificates.GetRenewalInfo(ctx, id)
	if err != nil {
		return nil, err
	}
	return &RenewalInfo{
		Start:          info.SuggestedWindow.Start,
		End:            info.SuggestedWindow.End,
		ExplanationURL: info.ExplanationURL,
		RetryAfter:     info.RetryAfter,
	}, nil
}

// Revoke revokes a certificate with the account key. reason is an RFC 5280 reason code (nil: unspecified).
func (c *Client) Revoke(ctx context.Context, leaf *x509.Certificate, reason *uint) error {
	return c.core.Certificates.Revoke(ctx, acme.RevokeCertMessage{
		Certificate: base64.RawURLEncoding.EncodeToString(leaf.Raw),
		Reason:      reason,
	})
}

// ARICertID is the RFC 9773 certificate identifier.
func ARICertID(leaf *x509.Certificate) (string, error) { return api.MakeARICertID(leaf) }

// RateLimited reports a refusal by the CA's rate limits (problem type "rateLimited", or HTTP 429 as some
// CAs answer over-quota requests) and the CA's Retry-After (0 when it sent none). Such a refusal costs
// nothing at the CA: the request may be repeated after Retry-After.
func RateLimited(err error) (retryAfter time.Duration, ok bool) {
	var pd *acme.ProblemDetails
	if !errors.As(err, &pd) {
		return 0, false
	}
	if pd.Type != acme.RateLimitedErrorType && pd.HTTPStatus != http.StatusTooManyRequests {
		return 0, false
	}
	return pd.RetryAfter, true
}

// SerialFromARICertID returns the serial number (lower-case hex, as stored) of an RFC 9773 certificate
// identifier: base64url(authority key identifier) "." base64url(serial number DER integer bytes).
func SerialFromARICertID(certID string) (string, error) {
	aki, serial, ok := strings.Cut(certID, ".")
	if !ok || aki == "" || serial == "" {
		return "", errors.New("malformed certificate identifier")
	}
	if _, err := base64.RawURLEncoding.DecodeString(aki); err != nil {
		return "", fmt.Errorf("malformed certificate identifier: %w", err)
	}
	b, err := base64.RawURLEncoding.DecodeString(serial)
	if err != nil {
		return "", fmt.Errorf("malformed certificate identifier: %w", err)
	}
	return new(big.Int).SetBytes(b).Text(16), nil
}

// ProblemDetail extracts a readable message from an upstream error (the CA's problem document if any).
func ProblemDetail(err error) string {
	var pd *acme.ProblemDetails
	if errors.As(err, &pd) {
		return strings.TrimSpace(pd.Error())
	}
	return err.Error()
}

func clampRetry(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return 2 * time.Second
	case d > 30*time.Second:
		return 30 * time.Second
	}
	return d
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
