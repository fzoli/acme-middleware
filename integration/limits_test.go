//go:build integration

package integration

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/acme"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/fzoli/acme-middleware/internal/issuer"
	"github.com/fzoli/acme-middleware/internal/metrics"
	"github.com/fzoli/acme-middleware/internal/registry"
	"github.com/fzoli/acme-middleware/internal/store"
	"github.com/fzoli/acme-middleware/internal/testutil"
	"github.com/fzoli/acme-middleware/internal/upstream"
)

// fakeCA is an upstream CA in memory: it signs every CSR at once and records the requests, so the rate
// limit tests control what the CA answers and see what the issuer asked for ("replaces").
type fakeCA struct {
	t    *testing.T
	key  crypto.Signer
	cert *x509.Certificate

	mu       sync.Mutex
	n        int
	requests []upstream.Request
	// rejectReplaces: a new order with "replaces" is refused with this ACME problem type.
	rejectReplaces string
	// dropReplaces: the order is opened without "replaces" (as lego does after "alreadyReplaced").
	dropReplaces bool
	// failAfterOrder: the order is opened, then the issuance fails (e.g. a challenge).
	failAfterOrder bool
	// rateLimited: a new order is refused with this problem (the CA's rate limits).
	rateLimited *acme.ProblemDetails
	// delay makes every issuance take this long (outside the lock, so issuances overlap); active and
	// maxActive count the overlapping ones.
	delay             time.Duration
	active, maxActive int
}

func newFakeCA(t *testing.T) *fakeCA {
	key := testutil.ECKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCA{t: t, key: key, cert: cert}
}

func (f *fakeCA) Issue(_ context.Context, req upstream.Request) ([]byte, error) {
	f.mu.Lock()
	f.active++
	f.maxActive = max(f.maxActive, f.active)
	delay := f.delay
	f.mu.Unlock()
	time.Sleep(delay)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active--
	f.requests = append(f.requests, req)
	f.n++
	if req.ResumeOrderURL == "" {
		if f.rateLimited != nil {
			if f.rateLimited.Type == acme.RateLimitedErrorType {
				return nil, &upstream.NewOrderError{Err: &acme.RateLimitedError{ProblemDetails: f.rateLimited, RetryAfter: f.rateLimited.RetryAfter}}
			}
			return nil, &upstream.NewOrderError{Err: f.rateLimited}
		}
		if req.ReplacesCertID != "" && f.rejectReplaces != "" {
			return nil, &upstream.NewOrderError{Err: &acme.ProblemDetails{Type: f.rejectReplaces, Detail: "replaces refused"}}
		}
		echo := req.ReplacesCertID
		if f.dropReplaces {
			echo = ""
		}
		if err := req.OnOrder(fmt.Sprintf("https://ca.test/order/%d", f.n), echo); err != nil {
			return nil, err
		}
	}
	if f.failAfterOrder {
		return nil, &acme.ProblemDetails{Type: acme.UnauthorizedErrorType, Detail: "challenge failed"}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(1000 + f.n)),
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		DNSNames: registry.CSRNames(req.CSR),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.cert, req.CSR.PublicKey, f.key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.cert.Raw})...), nil
}

func (f *fakeCA) GetRenewalInfo(context.Context, *x509.Certificate) (*upstream.RenewalInfo, error) {
	return nil, upstream.ErrNoARI
}

func (f *fakeCA) SupportsARI() bool { return true }

// calls is the number of Issue calls.
func (f *fakeCA) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// last is the last request.
func (f *fakeCA) last() upstream.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

func (f *fakeCA) set(fn func(*fakeCA)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

// limitsEnv is an issuer on its own database with the fake CA and a CSR directory.
type limitsEnv struct {
	t      *testing.T
	st     *store.Store
	reg    *registry.Holder
	ca     *fakeCA
	m      *metrics.Metrics
	iss    *issuer.Service
	csrDir string
}

func newLimitsEnv(t *testing.T, opts func(*issuer.Options)) *limitsEnv {
	t.Helper()
	f := newFixture(t)
	st, err := store.Open(context.Background(), f.dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	e := &limitsEnv{t: t, st: st, ca: newFakeCA(t), csrDir: f.csrDir}
	e.reg, err = registry.NewHolder(f.csrDir)
	if err != nil {
		t.Fatal(err)
	}
	e.iss = e.newIssuer(opts)
	return e
}

func (e *limitsEnv) newIssuer(opts func(*issuer.Options)) *issuer.Service {
	o := issuer.DefaultOptions()
	o.IssueTimeout, o.LockPoll = 30*time.Second, 100*time.Millisecond
	if opts != nil {
		opts(&o)
	}
	var out io.Writer = io.Discard
	if os.Getenv("IT_LOG") != "" {
		out = os.Stderr
	}
	e.m = metrics.New()
	return issuer.New(e.st, e.ca, e.reg, e.m, slog.New(slog.NewJSONHandler(out, nil)), o)
}

// register writes a CSR into the directory and reloads; it returns the entry.
func (e *limitsEnv) register(file string, key crypto.Signer, names ...string) *registry.Entry {
	e.t.Helper()
	testutil.WriteFile(e.t, e.csrDir, file+".pem", testutil.CSRPEM(e.t, key, names...))
	return e.reload(file + ".pem")
}

func (e *limitsEnv) reload(file string) *registry.Entry {
	e.t.Helper()
	if err := e.reg.Reload(); err != nil {
		e.t.Fatal(err)
	}
	for _, en := range e.reg.Get().Entries() {
		if en.File == file {
			return en
		}
	}
	return nil
}

func (e *limitsEnv) unregister(file string) {
	e.t.Helper()
	if err := os.Remove(e.csrDir + "/" + file + ".pem"); err != nil {
		e.t.Fatal(err)
	}
	e.reload("")
}

// nameSetKey is a name set entry for a new client key (the names must be registered as a name set).
func (e *limitsEnv) nameSetKey(names ...string) *registry.Entry {
	e.t.Helper()
	csr, err := x509.ParseCertificateRequest(testutil.CSR(e.t, testutil.ECKey(e.t), names...))
	if err != nil {
		e.t.Fatal(err)
	}
	en, err := e.reg.Get().Match(csr, true)
	if err != nil {
		e.t.Fatal(err)
	}
	return en
}

// get asks the issuer for the key's certificate (waits for the issuance).
func (e *limitsEnv) get(en *registry.Entry) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := e.iss.Get(ctx, en)
	return err
}

func (e *limitsEnv) mustGet(en *registry.Entry) {
	e.t.Helper()
	if err := e.get(en); err != nil {
		e.t.Fatalf("%s: %v", en.File, err)
	}
}

// mustRefuse expects a refusal by the middleware's limits, without an upstream request.
func (e *limitsEnv) mustRefuse(en *registry.Entry, contains string) {
	e.t.Helper()
	calls := e.ca.calls()
	err := e.get(en)
	var ie *issuer.IssueError
	if !errors.As(err, &ie) || !ie.RateLimited || !strings.Contains(err.Error(), contains) {
		e.t.Fatalf("%s: want a rate limit refusal with %q, got %v", en.File, contains, err)
	}
	if e.ca.calls() != calls {
		e.t.Fatalf("%s: refused, but asked the CA", en.File)
	}
}

func (e *limitsEnv) exec(query string, args ...any) {
	e.t.Helper()
	if _, err := e.st.Pool.Exec(context.Background(), query, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *limitsEnv) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.st.Pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *limitsEnv) str(query string, args ...any) string {
	e.t.Helper()
	var s *string
	if err := e.st.Pool.QueryRow(context.Background(), query, args...).Scan(&s); err != nil {
		e.t.Fatal(err)
	}
	if s == nil {
		return ""
	}
	return *s
}

// currentAri is the ARI cert id of the key's current certificate.
func (e *limitsEnv) currentAri(en *registry.Entry) string {
	return e.str("SELECT ari_cert_id FROM certificates WHERE key_id = $1 AND revoked_at IS NULL ORDER BY id DESC LIMIT 1", en.KeyID)
}

// dropCurrent makes the key need a certificate without one to replace (as after a revocation).
func (e *limitsEnv) dropCurrent(en *registry.Entry) {
	e.exec("UPDATE certificates SET revoked_at = now() WHERE key_id = $1", en.KeyID)
}

// pastRenewal moves the key's current certificate past its renewal time.
func (e *limitsEnv) pastRenewal(en *registry.Entry) {
	e.exec("UPDATE certificates SET renew_at = now() - interval '1 hour' WHERE key_id = $1", en.KeyID)
}

// renew runs the renewal of a registered key past its renewal time and waits for the new certificate.
func (e *limitsEnv) renew(en *registry.Entry) {
	e.t.Helper()
	before := e.count("SELECT count(*) FROM certificates WHERE key_id = $1", en.KeyID)
	e.pastRenewal(en)
	e.iss.Kick(en)
	deadline := time.Now().Add(30 * time.Second)
	for e.count("SELECT count(*) FROM certificates WHERE key_id = $1", en.KeyID) == before {
		if time.Now().After(deadline) {
			e.t.Fatalf("%s: no renewal", en.File)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// clearBackoff lets the next request try again at once.
func (e *limitsEnv) clearBackoff() { e.exec("UPDATE issuance_state SET backoff_until = NULL") }

// The name set budget: name set keys get certificates while the certificates of the names in 7 days (all,
// registered keys' included) stay below the budget minus the registered keys of the names; registered
// keys are never limited by it. A refusal is not a failure, makes no upstream request and waits until the
// oldest certificate leaves the window.
func TestNameSetBudget(t *testing.T) {
	e := newLimitsEnv(t, func(o *issuer.Options) { o.Limits.NameSetWeekly = 3 })
	testutil.WriteFile(t, e.csrDir, "portal.names", []byte(strings.Join(names, "\n")))
	fixed := e.register("fixed", testutil.ECKey(t), names...) // 1 of 3, and 1 kept: name set keys up to 2
	e.mustGet(fixed)
	e.mustGet(e.nameSetKey(names...)) // 2
	e.mustRefuse(e.nameSetKey(names...), "2 certificates for *.example.com,example.com in the last 7 days; of the name set budget of 3, 1 are kept")
	if n := e.count("SELECT count(*) FROM issuance_state WHERE consecutive_failures > 0"); n != 0 {
		t.Fatal("a refusal is not a failure")
	}
	if v := promtest.ToFloat64(e.m.RateLimited.WithLabelValues("names")); v != 1 {
		t.Fatalf("rate_limited_total{limit=names} = %v", v)
	}

	// The registered key is not limited: a new certificate (3 of 3) and another (4) still come.
	e.dropCurrent(fixed)
	e.mustGet(fixed)
	e.dropCurrent(fixed)
	e.mustGet(fixed)

	// Window edge: certificates older than 7 days no longer count.
	e.exec("UPDATE certificates SET created_at = now() - interval '7 days 1 hour'")
	e.clearBackoff()
	e.mustGet(e.nameSetKey(names...))

	// Without a budget (google, zerossl): no limit.
	g := newLimitsEnv(t, func(o *issuer.Options) { o.Limits.NameSetWeekly = 0 })
	testutil.WriteFile(t, g.csrDir, "portal.names", []byte(strings.Join(names, "\n")))
	g.reload("")
	for range 6 {
		g.mustGet(g.nameSetKey(names...))
	}
}

// Usage of the CA's limits (warnings only, nothing refused): certificates per name set and new name sets
// per registered domain in the last 7 days, the account's orders in the account window; every opened
// order is in the audit log with its kind (new name set, renewal, "replaces" echoed by the CA).
func TestUsageMetrics(t *testing.T) {
	e := newLimitsEnv(t, nil)
	a := e.register("a", testutil.ECKey(t), names...)
	b := e.register("b", testutil.ECKey(t), names...)
	c := e.register("c", testutil.ECKey(t), "*.c1.example.com")
	other := e.register("other", testutil.ECKey(t), "*.example.org")
	for _, en := range []*registry.Entry{a, b, c, other} {
		e.mustGet(en)
	}
	e.dropCurrent(a)
	e.mustGet(a)
	// An old name set: its first certificate is older than the window, its renewal is not new.
	e.exec("UPDATE certificates SET created_at = now() - interval '30 days' WHERE key_id = $1", other.KeyID)
	e.mustGet(e.register("other2", testutil.ECKey(t), "*.example.org"))
	prev := e.currentAri(c)
	e.renew(c)

	e.iss.Tick(context.Background())
	for kind, want := range map[string]int{"new": 3, "renewal": 3, "ari": 1} {
		if n := e.count("SELECT count(*) FROM upstream_orders WHERE kind = $1", kind); n != want {
			t.Errorf("%s orders = %d, want %d", kind, n, want)
		}
	}
	if n := e.count("SELECT count(*) FROM upstream_orders WHERE kind = 'ari' AND replaces = $1 AND key_id = $2 AND domains = '{example.com}'", prev, c.KeyID); n != 1 {
		t.Error("the replacing order is logged with the replaced certificate and the registered domains")
	}
	if v := promtest.ToFloat64(e.m.AccountOrders); v != 7 {
		t.Errorf("account_orders = %v, want 7", v)
	}
	if v := promtest.ToFloat64(e.m.RateLimit.WithLabelValues("account", "3h", "letsencrypt")); v != 300 {
		t.Errorf("rate_limit{account} = %v", v)
	}
	nameSet := strings.Join(names, ",")
	for _, c := range []struct {
		names string
		want  float64
	}{{nameSet, 3}, {"*.c1.example.com", 2}, {"*.example.org", 1}} {
		if v := promtest.ToFloat64(e.m.NameSetCertificates.WithLabelValues(c.names)); v != c.want {
			t.Errorf("name_set_certificates{%s} = %v, want %v", c.names, v, c.want)
		}
	}
	if v := promtest.ToFloat64(e.m.DomainNewNameSets.WithLabelValues("example.com")); v != 2 {
		t.Errorf("registered_domain_new_name_sets{example.com} = %v, want 2 (two name sets)", v)
	}
	if n := promtest.CollectAndCount(e.m.DomainNewNameSets); n != 1 {
		t.Errorf("%d domain series, want only example.com (example.org's name set is old)", n)
	}
	if v := promtest.ToFloat64(e.m.RateLimit.WithLabelValues("domain", "7d", "letsencrypt")); v != 50 {
		t.Errorf("rate_limit{domain} = %v", v)
	}
}

// A refusal by the CA's rate limits ("rateLimited", or HTTP 429 as Google answers) is not a failure: the
// next attempt waits for the CA's Retry-After (an hour without one), requests meanwhile get the refusal
// replayed without an upstream request, and the order is opened again afterwards.
func TestUpstreamRateLimited(t *testing.T) {
	e := newLimitsEnv(t, nil)
	a := e.register("a", testutil.ECKey(t), names...)
	e.ca.set(func(f *fakeCA) {
		f.rateLimited = &acme.ProblemDetails{Type: acme.RateLimitedErrorType, HTTPStatus: http.StatusTooManyRequests,
			Detail: "too many certificates (5) already issued for this exact set of identifiers", RetryAfter: 2 * time.Hour}
	})
	err := e.get(a)
	var ie *issuer.IssueError
	if !errors.As(err, &ie) || !ie.RateLimited || !strings.Contains(err.Error(), "rate limited by the upstream CA") ||
		!strings.Contains(err.Error(), "too many certificates") {
		t.Fatalf("want the CA's rate limit refusal, got %v", err)
	}
	if d := time.Until(ie.RetryAt); d < 119*time.Minute || d > 121*time.Minute {
		t.Fatalf("retry in %v, want the CA's Retry-After (2 h)", d)
	}
	if n := e.count("SELECT consecutive_failures FROM issuance_state"); n != 0 {
		t.Fatalf("consecutive failures = %d: a rate limit refusal is not a failure", n)
	}
	wait := e.count("SELECT extract(epoch FROM backoff_until - now())::int FROM issuance_state")
	if wait < 7100 || wait > 7210 {
		t.Fatalf("next attempt in %d s, want 7200", wait)
	}
	if v := promtest.ToFloat64(e.m.RateLimited.WithLabelValues("upstream")); v != 1 {
		t.Fatalf("rate_limited_total{limit=upstream} = %v", v)
	}
	calls := e.ca.calls()
	if err := e.get(a); !errors.As(err, &ie) || !ie.RateLimited || e.ca.calls() != calls {
		t.Fatalf("replayed without an upstream request: %v, %d calls", err, e.ca.calls()-calls)
	}

	// Google style: HTTP 429 with another problem type, no Retry-After: an hour.
	e.ca.set(func(f *fakeCA) {
		f.rateLimited = &acme.ProblemDetails{Type: acme.ServerInternalErrorType, HTTPStatus: http.StatusTooManyRequests, Detail: "quota exceeded"}
	})
	e.clearBackoff()
	if err := e.get(a); !errors.As(err, &ie) || !ie.RateLimited {
		t.Fatalf("HTTP 429: %v", err)
	}
	if wait := e.count("SELECT extract(epoch FROM backoff_until - now())::int FROM issuance_state"); wait < 3500 || wait > 3610 {
		t.Fatalf("without Retry-After: next attempt in %d s, want 3600", wait)
	}

	// After the wait: issued.
	e.ca.set(func(f *fakeCA) { f.rateLimited = nil })
	e.clearBackoff()
	e.mustGet(a)
}

// "replaces" names only the key's own current certificate: a key's first certificate, a new key next to
// (or instead of) another key with the same names, and a name set key's first certificate replace
// nothing; a renewal replaces the key's own certificate.
func TestReplacesOwnCertificate(t *testing.T) {
	e := newLimitsEnv(t, nil)
	testutil.WriteFile(t, e.csrDir, "portal.names", []byte(strings.Join(names, "\n")))
	old := e.register("a-old", testutil.ECKey(t), names...)
	e.mustGet(old)
	if r := e.ca.last(); r.ReplacesCertID != "" {
		t.Fatalf("first certificate replaces %q", r.ReplacesCertID)
	}
	prev := e.currentAri(old)
	e.renew(old)
	if r := e.ca.last(); r.ReplacesCertID != prev {
		t.Fatalf("renewal replaces %q, want its own %q", r.ReplacesCertID, prev)
	}
	if n := e.count("SELECT count(*) FROM certificates WHERE replaces = $1", prev); n != 1 {
		t.Fatal("the replaced certificate is recorded")
	}

	e.unregister("a-old") // rotation in one step
	rotated := e.register("b-new", testutil.ECKey(t), names...)
	e.mustGet(rotated)
	if r := e.ca.last(); r.ReplacesCertID != "" {
		t.Fatalf("a new key replaces %q", r.ReplacesCertID)
	}
	e.mustGet(e.nameSetKey(names...))
	if r := e.ca.last(); r.ReplacesCertID != "" {
		t.Fatalf("a name set key replaces %q", r.ReplacesCertID)
	}
}

// The CA refuses "replaces" (e.g. "alreadyReplaced"): the order is opened again without it; an order
// opened without the "replaces" asked for (lego after "alreadyReplaced") is stored without it.
func TestReplacesRejected(t *testing.T) {
	e := newLimitsEnv(t, nil)
	a := e.register("a", testutil.ECKey(t), names...)
	e.mustGet(a)

	e.ca.set(func(f *fakeCA) { f.rejectReplaces = acme.AlreadyReplacedErrorType })
	calls := e.ca.calls()
	e.renew(a)
	if e.ca.calls() != calls+2 || e.ca.last().ReplacesCertID != "" {
		t.Fatal("want one attempt with replaces, then one without")
	}

	e.ca.set(func(f *fakeCA) { f.rejectReplaces, f.dropReplaces = "", true })
	e.renew(a)
	if n := e.count("SELECT count(*) FROM certificates WHERE key_id = $1 AND replaces IS NULL", a.KeyID); n != 3 {
		t.Fatalf("%d certificates without replaces, want 3 (first, refused replaces, dropped replaces)", n)
	}
}

// Two instances, one slot left: one upstream order only (the name locks serialize the check).
func TestLimitLastSlotTwoInstances(t *testing.T) {
	e := newLimitsEnv(t, func(o *issuer.Options) { o.Limits.NameSetWeekly = 2 })
	testutil.WriteFile(t, e.csrDir, "portal.names", []byte("*.example.com\n"))
	e.reload("")
	e.mustGet(e.nameSetKey("*.example.com")) // 1 of 2
	second := e.newIssuer(func(o *issuer.Options) { o.Limits.NameSetWeekly = 2 })

	calls := e.ca.calls()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, iss := range []*issuer.Service{e.iss, second} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, errs[i] = iss.Get(ctx, e.nameSetKey("*.example.com"))
		}()
	}
	wg.Wait()
	if e.ca.calls() != calls+1 {
		t.Fatalf("upstream orders = %d, want 1", e.ca.calls()-calls)
	}
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("one must succeed, one be refused: %v / %v", errs[0], errs[1])
	}
}

// Issuances of different names run in parallel up to MaxIssuances (each holds a database connection for
// its whole duration); the others wait for a slot and then run.
func TestMaxIssuances(t *testing.T) {
	e := newLimitsEnv(t, func(o *issuer.Options) { o.MaxIssuances = 2 })
	e.ca.set(func(f *fakeCA) { f.delay = 500 * time.Millisecond })
	var entries []*registry.Entry
	for _, d := range []string{"a.example.com", "b.example.org", "c.example.net", "d.example.info"} {
		entries = append(entries, e.register(d, testutil.ECKey(t), "*."+d))
	}
	var wg sync.WaitGroup
	errs := make([]error, len(entries))
	for i, en := range entries {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = e.get(en)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("%s: %v", entries[i].File, err)
		}
	}
	var maxActive int
	e.ca.set(func(f *fakeCA) { maxActive = f.maxActive })
	if maxActive != 2 {
		t.Fatalf("%d issuances at once, want 2", maxActive)
	}
}
