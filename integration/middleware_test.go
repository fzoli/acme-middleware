//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
	jose "github.com/go-jose/go-jose/v4"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/fzoli/acme-middleware/internal/config"
	"github.com/fzoli/acme-middleware/internal/dbq"
	"github.com/fzoli/acme-middleware/internal/issuer"
	"github.com/fzoli/acme-middleware/internal/pemutil"
	"github.com/fzoli/acme-middleware/internal/testutil"
	"github.com/fzoli/acme-middleware/internal/upstream"
)

var names = []string{"*.example.com", "example.com"}

func leafOf(t *testing.T, chain []byte) *x509.Certificate {
	t.Helper()
	certs, err := pemutil.ParseChain(chain)
	if err != nil {
		t.Fatalf("parse chain: %v\n%s", err, chain)
	}
	if len(certs) < 2 {
		t.Fatalf("chain has %d certificates, want leaf + issuer", len(certs))
	}
	return certs[0]
}

func checkLeaf(t *testing.T, leaf *x509.Certificate, key crypto.Signer) {
	t.Helper()
	want, _ := x509.MarshalPKIXPublicKey(key.Public())
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, want) {
		t.Fatal("certificate is not for the registered key")
	}
	if strings.Join(leaf.DNSNames, ",") != "*.example.com,example.com" && strings.Join(leaf.DNSNames, ",") != "example.com,*.example.com" {
		t.Fatalf("names = %v", leaf.DNSNames)
	}
}

// POST /cert: first request issues (waits), the next one is served from the cache; refusals.
func TestCertEndpoint(t *testing.T) {
	f := newFixture(t)
	key := testutil.RSAKey(t)
	csr := f.register("example", key, names...)
	m := f.start(nil)

	code, body := m.postCert(t, csr, "")
	if code != http.StatusOK {
		t.Fatalf("first request: %d %s", code, body)
	}
	first := leafOf(t, body)
	checkLeaf(t, first, key)

	// The same key with a freshly signed CSR (names in another order) hits the cache.
	code, body = m.postCert(t, testutil.CSRPEM(t, key, "example.com", "*.example.com"), "")
	if code != http.StatusOK {
		t.Fatalf("second request: %d %s", code, body)
	}
	if leafOf(t, body).SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatal("second request must be served from the cache")
	}
	if n := m.count(t, "SELECT count(*) FROM certificates"); n != 1 {
		t.Fatalf("certificates = %d, want 1", n)
	}

	// Refusals: unknown key, different names, not a CSR.
	if code, body = m.postCert(t, testutil.CSRPEM(t, testutil.RSAKey(t), names...), ""); code != http.StatusForbidden {
		t.Fatalf("unknown key: %d %s", code, body)
	}
	if code, body = m.postCert(t, testutil.CSRPEM(t, key, "example.com"), ""); code != http.StatusForbidden {
		t.Fatalf("other names: %d %s", code, body)
	}
	if code, _ = m.postCert(t, []byte("hello"), ""); code != http.StatusBadRequest {
		t.Fatalf("garbage: %d", code)
	}
	if n := m.count(t, "SELECT count(*) FROM serve_log WHERE entrypoint = 'cert' AND result = 'refused'"); n != 2 {
		t.Fatalf("refusals logged = %d, want 2", n)
	}
}

// legoUser is an ACME account for the lego library client.
type legoUser struct {
	key crypto.Signer
	reg *acme.ExtendedAccount
}

func (u *legoUser) GetEmail() string                       { return "" }
func (u *legoUser) GetRegistration() *acme.ExtendedAccount { return u.reg }
func (u *legoUser) GetPrivateKey() crypto.Signer           { return u.key }

func legoClient(t *testing.T, m *instance) *lego.Client {
	t.Helper()
	cfg := lego.NewConfig(&legoUser{key: testutil.ECKey(t)})
	cfg.CADirURL = m.srv.URL + "/acme/directory"
	cfg.HTTPClient = m.srv.Client()
	c, err := lego.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func obtain(t *testing.T, c *lego.Client, key crypto.Signer, names ...string) (*certificate.Resource, error) {
	t.Helper()
	csr, err := x509.ParseCertificateRequest(testutil.CSR(t, key, names...))
	if err != nil {
		t.Fatal(err)
	}
	return c.Certificate.ObtainForCSR(context.Background(), certificate.ObtainForCSRRequest{CSR: csr, Bundle: true})
}

// ACME with lego (the library Traefik uses): no challenge is solved by the client; the first order waits
// for the issuance (processing), the second one is valid at once from the cache.
func TestACMEWithLego(t *testing.T) {
	f := newFixture(t)
	key := testutil.RSAKey(t)
	f.register("example", key, names...)
	m := f.start(nil)

	c := legoClient(t, m)
	if _, err := c.Registration.Register(context.Background(), registration.RegisterOptions{TermsOfServiceAgreed: true}); err != nil {
		t.Fatal(err)
	}

	res, err := obtain(t, c, key, names...)
	if err != nil {
		t.Fatalf("first obtain (lazy issuance): %v", err)
	}
	first := leafOf(t, res.Certificate)
	checkLeaf(t, first, key)

	res, err = obtain(t, c, key, "example.com", "*.example.com")
	if err != nil {
		t.Fatalf("second obtain: %v", err)
	}
	if leafOf(t, res.Certificate).SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatal("second order must be served from the cache")
	}

	// Not registered names: refused at newOrder.
	if _, err := obtain(t, c, key, "other.example.com"); err == nil || !strings.Contains(err.Error(), "rejectedIdentifier") {
		t.Fatalf("unregistered names: %v", err)
	}
	// Registered names, unknown key: refused at finalize.
	if _, err := obtain(t, c, testutil.RSAKey(t), names...); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("unknown key: %v", err)
	}
	if n := m.count(t, "SELECT count(*) FROM certificates"); n != 1 {
		t.Fatalf("certificates = %d, want 1", n)
	}
}

// The optional API key: EAB for ACME accounts, bearer token for POST /cert.
func TestAPIKey(t *testing.T) {
	const kid, hmacKey = "deploy", "c2VjcmV0LWtleS1mb3ItdGhlLW1pZGRsZXdhcmUtdGVzdHM"
	f := newFixture(t)
	key := testutil.ECKey(t)
	csr := f.register("example", key, names...)
	m := f.start(func(c *config.Config) { c.APIKeyID, c.APIKey = kid, hmacKey })

	if code, _ := m.postCert(t, csr, ""); code != http.StatusUnauthorized {
		t.Fatalf("without API key: %d", code)
	}
	if code, _ := m.postCert(t, csr, "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("wrong API key: %d", code)
	}
	if code, body := m.postCert(t, csr, hmacKey); code != http.StatusOK {
		t.Fatalf("with API key: %d %s", code, body)
	}
	// Refused without the key: counted, not written to the serving log.
	if v := promtest.ToFloat64(m.Metrics.Requests.WithLabelValues("cert", "unauthorized")); v != 2 {
		t.Fatalf("unauthorized requests metric = %v, want 2", v)
	}
	if n := m.count(t, "SELECT count(*) FROM serve_log WHERE result = 'unauthorized'"); n != 0 {
		t.Fatalf("unauthorized serve_log rows = %d, want 0", n)
	}

	c := legoClient(t, m)
	ctx := context.Background()
	if _, err := c.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true}); err == nil ||
		!strings.Contains(err.Error(), "externalAccountRequired") {
		t.Fatalf("account without EAB: %v", err)
	}
	if _, err := c.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{
		TermsOfServiceAgreed: true, Kid: kid, HmacEncoded: "d3Jvbmc"}); err == nil {
		t.Fatal("account with a wrong EAB key must be refused")
	}
	c = legoClient(t, m)
	if _, err := c.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{
		TermsOfServiceAgreed: true, Kid: kid, HmacEncoded: hmacKey}); err != nil {
		t.Fatalf("account with EAB: %v", err)
	}
	if _, err := obtain(t, c, key, names...); err != nil {
		t.Fatalf("obtain with EAB account: %v", err)
	}
	if v := promtest.ToFloat64(m.Metrics.AccountsCreated.WithLabelValues("true")); v != 1 {
		t.Fatalf("accounts created with EAB = %v, want 1", v)
	}
	if v := promtest.ToFloat64(m.Metrics.AccountsCreated.WithLabelValues("false")); v != 0 {
		t.Fatalf("accounts created without EAB = %v, want 0", v)
	}
	if v := promtest.ToFloat64(m.Metrics.ACMEProblems.WithLabelValues("/acme/new-account", "externalAccountRequired")); v != 1 {
		t.Fatalf("externalAccountRequired problems = %v, want 1", v)
	}
}

// Requests without a valid account key write nothing to the database; a nonce is accepted once.
func TestNonces(t *testing.T) {
	f := newFixture(t)
	f.register("example", testutil.ECKey(t), names...)
	m := f.start(nil)
	client := m.srv.Client()

	nonce := func() string {
		t.Helper()
		resp, err := client.Head(m.srv.URL + "/acme/new-nonce")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		n := resp.Header.Get("Replay-Nonce")
		if n == "" {
			t.Fatal("no Replay-Nonce")
		}
		return n
	}
	key := testutil.ECKey(t)
	// post sends a JWS signed with key: embedded jwk, or the account URL kid when set.
	post := func(url, n, kid, payload string) (int, string) {
		t.Helper()
		opts := (&jose.SignerOptions{EmbedJWK: kid == ""}).WithHeader("nonce", n).WithHeader("url", url)
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, opts)
		if err != nil {
			t.Fatal(err)
		}
		jws, err := signer.Sign([]byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Post(url, "application/jose+json", strings.NewReader(jws.FullSerialize()))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// Unauthenticated traffic: nonces, an unknown account, a forged nonce.
	for range 20 {
		nonce()
	}
	if code, body := post(m.srv.URL+"/acme/new-order", nonce(), m.srv.URL+"/acme/account/999", `{}`); code != http.StatusBadRequest ||
		!strings.Contains(body, "accountDoesNotExist") {
		t.Fatalf("unknown account: %d %s", code, body)
	}
	if code, body := post(m.srv.URL+"/acme/new-account", "Zm9yZ2Vk", "", `{"termsOfServiceAgreed":true}`); code != http.StatusBadRequest ||
		!strings.Contains(body, "badNonce") {
		t.Fatalf("forged nonce: %d %s", code, body)
	}
	if n := m.count(t, "SELECT count(*) FROM acme_nonces"); n != 0 {
		t.Fatalf("acme_nonces rows after unauthenticated requests = %d, want 0", n)
	}
	if v := promtest.ToFloat64(m.Metrics.ACMEProblems.WithLabelValues("/acme/new-order", "accountDoesNotExist")); v != 1 {
		t.Fatalf("accountDoesNotExist problems = %v, want 1", v)
	}
	if v := promtest.ToFloat64(m.Metrics.ACMEProblems.WithLabelValues("/acme/new-account", "badNonce")); v != 1 {
		t.Fatalf("badNonce problems = %v, want 1", v)
	}

	// A signed request uses up its nonce: the replay is refused. A nonce from another instance on the
	// same database (same account key, so same nonce key) is accepted.
	other := f.start(nil)
	n := nonce()
	for i, want := range []string{"accountDoesNotExist", "badNonce"} {
		if code, body := post(other.srv.URL+"/acme/new-account", n, "", `{"onlyReturnExisting":true}`); !strings.Contains(body, want) {
			t.Fatalf("request %d: %d %s, want %s", i, code, body, want)
		}
	}
	if n := m.count(t, "SELECT count(*) FROM acme_nonces"); n != 1 {
		t.Fatalf("acme_nonces rows = %d, want 1 (the used nonce)", n)
	}
}

// Two instances on one database: concurrent requests to both result in a single upstream issuance.
func TestMultiInstanceSingleIssuance(t *testing.T) {
	f := newFixture(t)
	key := testutil.ECKey(t)
	csr := f.register("example", key, names...)
	a := f.start(nil)
	b := f.start(nil)

	var wg sync.WaitGroup
	serials := make(chan string, 10)
	for i := range 10 {
		m := a
		if i%2 == 1 {
			m = b
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, body := m.postCert(t, csr, "")
			if code != http.StatusOK {
				t.Errorf("request %d: %d %s", i, code, body)
				return
			}
			serials <- leafOf(t, body).SerialNumber.String()
		}()
	}
	wg.Wait()
	close(serials)
	seen := map[string]bool{}
	for s := range serials {
		seen[s] = true
	}
	if len(seen) != 1 {
		t.Fatalf("got %d different certificates, want 1", len(seen))
	}
	if n := a.count(t, "SELECT count(*) FROM certificates"); n != 1 {
		t.Fatalf("certificates = %d, want 1", n)
	}
	if n := strings.Count(f.logs.String(), `"msg":"requesting certificate upstream"`); n != 1 {
		t.Fatalf("upstream requests = %d, want 1", n)
	}
}

// A failed issuance is reported with the upstream error; within the backoff the error is replayed
// without a new upstream attempt.
func TestFailureBackoff(t *testing.T) {
	f := newFixture(t)
	key := testutil.ECKey(t)
	csr := f.register("example", key, names...)
	m := f.start(func(c *config.Config) { c.ChalltestsrvURL = "http://127.0.0.1:1" })

	code, body := m.postCert(t, csr, "")
	if code != http.StatusBadGateway || !strings.Contains(string(body), "issuance failed") {
		t.Fatalf("first request: %d %s", code, body)
	}
	code, body = m.postCert(t, csr, "")
	if code != http.StatusBadGateway || !strings.Contains(string(body), "no retry before") {
		t.Fatalf("second request: %d %s", code, body)
	}
	if n := m.count(t, "SELECT consecutive_failures FROM issuance_state"); n != 1 {
		t.Fatalf("consecutive failures = %d, want 1 (no second attempt)", n)
	}
}

// Proactive issuance at load, renewal at the stored renewal time (old certificate stays servable until
// replaced), ARI: the renewal replaces the first certificate.
func TestProactiveRenewalAndARI(t *testing.T) {
	f := newFixture(t)
	key := testutil.ECKey(t)
	csr := f.register("example", key, names...)
	m := f.start(nil)
	ctx := context.Background()

	m.Issuer.Tick(ctx) // starts the first issuance in the background
	first := waitCert(t, m, "")
	if !m.Upstream.SupportsARI() {
		t.Fatal("Pebble advertises ARI")
	}
	// The renewal time is in [0.45, 0.55) of the lifetime and the same as migration 00004 computes for
	// certificates stored before it.
	if n := m.count(t, `SELECT count(*) FROM certificates WHERE
		renew_at >= not_before + (not_after - not_before) * 0.45 AND renew_at < not_before + (not_after - not_before) * 0.55 AND
		abs(extract(epoch FROM renew_at - (not_before + (not_after - not_before)
			* (0.45 + 0.10 * ('x' || substr(encode(sha256(convert_to(serial, 'UTF8')), 'hex'), 1, 8))::bit(32)::bigint / 4294967296.0)))) < 1`); n != 1 {
		t.Fatal("renewal time differs from the migration's formula or is outside [0.45, 0.55) of the lifetime")
	}

	// ARI is checked on the next tick.
	m.Issuer.Tick(ctx)
	if n := m.count(t, "SELECT count(*) FROM certificates WHERE ari_window_start IS NOT NULL"); n != 1 {
		t.Fatalf("ARI window not stored")
	}

	// Past the renewal time: a request still gets the current certificate and starts the renewal.
	if _, err := m.Store.Pool.Exec(ctx, "UPDATE certificates SET renew_at = now() - interval '1 minute'"); err != nil {
		t.Fatal(err)
	}
	code, body := m.postCert(t, csr, "")
	if code != http.StatusOK || leafOf(t, body).SerialNumber.Text(16) != first.Serial {
		t.Fatalf("stale certificate must be served while renewing: %d", code)
	}
	second := waitCert(t, m, first.Serial)
	if n := m.count(t, "SELECT count(*) FROM certificates"); n != 2 {
		t.Fatalf("certificates = %d, want 2 (old one kept)", n)
	}
	code, body = m.postCert(t, csr, "")
	if code != http.StatusOK || leafOf(t, body).SerialNumber.Text(16) != second.Serial {
		t.Fatal("renewed certificate must be served")
	}
	if !strings.Contains(f.logs.String(), `"replaces":"`+first.AriCertID+`"`) {
		t.Fatalf("renewal replacing the first certificate not logged\n%s", f.logs.String())
	}
	if n := m.count(t, "SELECT count(*) FROM certificates WHERE replaces = $1", first.AriCertID); n != 1 {
		t.Fatal("the renewal replaces the first certificate")
	}
}

// waitCert waits until the current certificate differs from serial (empty: until there is one).
func waitCert(t *testing.T, m *instance, serial string) dbq.Certificate {
	t.Helper()
	keyID := m.Registry.Get().Entries()[0].KeyID
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		c, err := m.Store.CurrentCertificate(context.Background(), keyID)
		if err == nil && c.Serial != serial {
			return c
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("no new certificate")
	return dbq.Certificate{}
}

// The middleware's own renewalInfo (RFC 9773) for its clients: a registered key's window starts an hour
// after the middleware's renewal time (the new certificate is in the cache by then), a name set key's at
// its renewal time; a replaced, revoked or unknown certificate has a window in the past / no answer.
func TestClientARI(t *testing.T) {
	f := newFixture(t)
	key := testutil.ECKey(t)
	f.register("example", key, names...)
	m := f.start(nil)
	ctx := context.Background()

	c := legoClient(t, m)
	if _, err := c.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true}); err != nil {
		t.Fatal(err)
	}
	res, err := obtain(t, c, key, names...)
	if err != nil {
		t.Fatal(err)
	}
	first := leafOf(t, res.Certificate)
	info, err := c.Certificate.GetRenewalInfo(ctx, first)
	if err != nil {
		t.Fatalf("renewalInfo: %v", err)
	}
	stored, err := m.Store.GetCertificateBySerial(ctx, first.SerialNumber.Text(16))
	if err != nil {
		t.Fatal(err)
	}
	start := issuer.RenewAt(&stored).Add(time.Hour)
	lifetime := stored.NotAfter.Time.Sub(stored.NotBefore.Time)
	if !info.SuggestedWindow.Start.Equal(start.Truncate(time.Second)) ||
		!info.SuggestedWindow.End.Equal(start.Add(lifetime/20).Truncate(time.Second)) {
		t.Fatalf("window %v - %v, want %v + %v", info.SuggestedWindow.Start, info.SuggestedWindow.End, start, lifetime/20)
	}
	if info.RetryAfter != 6*time.Hour {
		t.Fatalf("Retry-After %v", info.RetryAfter)
	}
	if at := (&certificate.RenewalInfo{ExtendedRenewalInfo: info.ExtendedRenewalInfo}).ShouldRenewAt(time.Now(), time.Hour); at != nil {
		t.Fatalf("a fresh certificate is not renewed now (%v)", at)
	}

	// A name set key's certificate: from its renewal time.
	execSQL(t, m, "UPDATE certificates SET dynamic = true WHERE id = $1", stored.ID)
	if info, err = c.Certificate.GetRenewalInfo(ctx, first); err != nil ||
		!info.SuggestedWindow.Start.Equal(issuer.RenewAt(&stored).Truncate(time.Second)) {
		t.Fatalf("name set key: %v %v", info, err)
	}
	execSQL(t, m, "UPDATE certificates SET dynamic = false WHERE id = $1", stored.ID)

	// Renewed by the middleware: the old certificate's window is in the past.
	execSQL(t, m, "UPDATE certificates SET renew_at = now() - interval '1 minute' WHERE id = $1", stored.ID)
	m.Issuer.Tick(ctx)
	second := waitCert(t, m, stored.Serial)
	if info, err = c.Certificate.GetRenewalInfo(ctx, first); err != nil || !info.SuggestedWindow.End.Before(time.Now()) {
		t.Fatalf("replaced certificate: %v %v", info, err)
	}
	if res, err = obtain(t, c, key, names...); err != nil || leafOf(t, res.Certificate).SerialNumber.Text(16) != second.Serial {
		t.Fatalf("renewing in the window gets the renewed certificate: %v", err)
	}

	// Revoked: renew now.
	execSQL(t, m, "UPDATE certificates SET revoked_at = now() WHERE id = $1", second.ID)
	if info, err = c.Certificate.GetRenewalInfo(ctx, leafOf(t, res.Certificate)); err != nil || !info.SuggestedWindow.End.Before(time.Now()) {
		t.Fatalf("revoked certificate: %v %v", info, err)
	}

	// A certificate the middleware did not issue: no renewal information.
	if _, err := c.Certificate.GetRenewalInfo(ctx, foreignCert(t)); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("unknown certificate: %v", err)
	}
}

// An order left behind by a crashed instance is resumed instead of opening a new one.
func TestResumeOrder(t *testing.T) {
	f := newFixture(t)
	key := testutil.ECKey(t)
	csr := f.register("example", key, names...)
	m := f.start(nil)
	ctx := context.Background()
	e := m.Registry.Get().Entries()[0]

	// Simulate a crash right after the upstream order was created.
	var orderURL string
	errCrash := errors.New("crash")
	_, err := m.Upstream.Issue(ctx, upstream.Request{CSR: e.CSR, OnOrder: func(u, _ string) error {
		orderURL = u
		return errCrash
	}})
	if !errors.Is(err, errCrash) || orderURL == "" {
		t.Fatalf("simulated crash: %v", err)
	}
	if err := m.Store.SetIssuanceOrder(ctx, dbq.SetIssuanceOrderParams{KeyID: e.KeyID, OrderUrl: &orderURL}); err != nil {
		t.Fatal(err)
	}

	if code, body := m.postCert(t, csr, ""); code != http.StatusOK {
		t.Fatalf("request: %d %s", code, body)
	}
	if !strings.Contains(f.logs.String(), `"resume":true`) {
		t.Fatal("stored order was not resumed")
	}
	if n := m.count(t, "SELECT count(*) FROM issuance_state WHERE order_url IS NULL"); n != 1 {
		t.Fatal("order URL must be cleared after success")
	}
}

// A stored order finalized for another key meanwhile (Let's Encrypt hands a left-behind pending order to
// the next new-order of the same account and names, whatever the key) is dropped: a new order is opened
// for the key instead of failing on the other key's certificate until the order expires.
func TestResumeOrderFinalizedForAnotherKey(t *testing.T) {
	f := newFixture(t)
	key := testutil.ECKey(t)
	csr := f.register("example", key, names...)
	m := f.start(nil)
	ctx := context.Background()
	e := m.Registry.Get().Entries()[0]

	// The key's attempt opens an order and is interrupted.
	var orderURL string
	errCrash := errors.New("crash")
	if _, err := m.Upstream.Issue(ctx, upstream.Request{CSR: e.CSR, OnOrder: func(u, _ string) error {
		orderURL = u
		return errCrash
	}}); !errors.Is(err, errCrash) {
		t.Fatalf("simulated crash: %v", err)
	}
	if err := m.Store.SetIssuanceOrder(ctx, dbq.SetIssuanceOrderParams{KeyID: e.KeyID, OrderUrl: &orderURL}); err != nil {
		t.Fatal(err)
	}
	// Another key of the same names finishes that order.
	other, err := x509.ParseCertificateRequest(testutil.CSR(t, testutil.ECKey(t), names...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Upstream.Issue(ctx, upstream.Request{CSR: other, ResumeOrderURL: orderURL}); err != nil {
		t.Fatalf("other key: %v", err)
	}

	code, body := m.postCert(t, csr, "")
	if code != http.StatusOK {
		t.Fatalf("request: %d %s\n%s", code, body, f.logs.String())
	}
	checkLeaf(t, leafOf(t, body), key)
	if !strings.Contains(f.logs.String(), "stored upstream order not usable") {
		t.Fatal("dropping the stored order not logged")
	}
	if n := m.count(t, "SELECT count(*) FROM upstream_orders WHERE key_id = $1 AND order_url <> $2", e.KeyID, orderURL); n != 1 {
		t.Fatal("a new order must be opened and logged")
	}
	if n := m.count(t, "SELECT count(*) FROM issuance_state WHERE order_url IS NULL AND consecutive_failures = 0"); n != 1 {
		t.Fatal("no failure, order URL cleared")
	}
}

func execSQL(t *testing.T, m *instance, query string, args ...any) {
	t.Helper()
	if _, err := m.Store.Pool.Exec(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}

// foreignCert is a certificate the middleware never issued.
func foreignCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key := testutil.ECKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(424242), AuthorityKeyId: []byte{9, 9, 9},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
