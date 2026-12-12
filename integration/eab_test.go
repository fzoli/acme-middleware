//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/fzoli/acme-middleware/internal/app"
	"github.com/fzoli/acme-middleware/internal/config"
	"github.com/fzoli/acme-middleware/internal/testutil"
	"github.com/fzoli/acme-middleware/internal/upstream"
)

// MAC keys of Pebble's pebble-config-external-account-bindings.json.
const (
	pebbleEABKID   = "kid-1"
	pebbleEABHMAC  = "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W"
	pebbleEABOther = "b10lLJs8l1GPIzsLP0s6pMt8O0XVGnfTaCeROxQM0BIt2XrJMDHJZBM5NuQmQJQH" // kid-2's MAC key
)

// startPebbleEAB starts a Pebble that requires an external account binding (as Google Trust Services
// and ZeroSSL do) and returns its directory URL.
func startPebbleEAB(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	c, err := testcontainers.Run(ctx, pebbleImage,
		network.WithNetwork([]string{"pebble-eab"}, shared.network),
		testcontainers.WithCmd("-config", "/test/config/pebble-config-external-account-bindings.json", "-dnsserver", "challtestsrv:8053"),
		testcontainers.WithEnv(map[string]string{"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0"}),
		testcontainers.WithExposedPorts("14000/tcp"),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("14000/tcp")),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	host, err := endpoint(ctx, c, "14000/tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	return "https://" + strings.Replace(host, "127.0.0.1", "localhost", 1) + "/dir"
}

// An upstream CA requiring an external account binding: no account without it; the binding creates
// the account; afterwards the existing account is found without sending the binding again (a single-use
// or expired EAB secret does not matter); certificates are issued through it.
func TestUpstreamEAB(t *testing.T) {
	f := newFixture(t)
	dir := startPebbleEAB(t)
	ctx := context.Background()
	cfg := func(kid, hmac string) *config.Config {
		c := f.config()
		c.UpstreamDirectory, c.UpstreamEABKID, c.UpstreamEABHMAC = dir, kid, hmac
		return c
	}

	if _, err := app.NewUpstream(ctx, cfg("", "")); err == nil || !strings.Contains(err.Error(), "externalAccountRequired") {
		t.Fatalf("without EAB: %v", err)
	}
	up, err := app.NewUpstream(ctx, cfg(pebbleEABKID, pebbleEABHMAC))
	if err != nil {
		t.Fatalf("with EAB: %v", err)
	}
	// The same account key again: the existing account is looked up, the binding is not sent (Pebble
	// would accept it for a known key, so the requests are recorded).
	rec := &accountRecorder{}
	key, err := upstream.LoadAccountKey(f.accountKey)
	if err != nil {
		t.Fatal(err)
	}
	again, err := upstream.New(ctx, upstream.Config{DirectoryURL: dir, AccountKey: key,
		EABKID: pebbleEABKID, EABHMAC: pebbleEABHMAC, HTTPClient: rec.client(t), DNSProvider: noDNS{}})
	if err != nil || again.AccountURL() != up.AccountURL() {
		t.Fatalf("existing account: %v, %q want %q", err, again.AccountURL(), up.AccountURL())
	}
	if p := rec.get(); len(p) != 1 || !strings.Contains(p[0], `"onlyReturnExisting":true`) || strings.Contains(p[0], "externalAccountBinding") {
		t.Fatalf("existing account: want one lookup without the binding, got %q", p)
	}
	// A new account key with that wrong binding: refused, so the binding is really checked.
	c := cfg(pebbleEABKID, pebbleEABOther)
	c.UpstreamAccountKey = testutil.WriteFile(t, t.TempDir(), "account.pem", testutil.KeyPEM(t, testutil.ECKey(t)))
	if _, err := app.NewUpstream(ctx, c); err == nil {
		t.Fatal("a new account with a wrong binding was created")
	}

	csr := f.register("eab", testutil.ECKey(t), names...)
	m := f.start(func(c *config.Config) {
		c.UpstreamDirectory, c.UpstreamEABKID, c.UpstreamEABHMAC = dir, pebbleEABKID, pebbleEABHMAC
	})
	if code, body := m.postCert(t, csr, ""); code != http.StatusOK {
		t.Fatalf("certificate through the EAB account: %d %s\n%s", code, body, f.logs.String())
	}
	if !strings.Contains(f.logs.String(), `"eab":true`) {
		t.Fatal("startup log does not show the EAB")
	}
}

// accountRecorder records the JWS payloads of the newAccount requests of an upstream client.
type accountRecorder struct {
	mu       sync.Mutex
	payloads []string
	next     http.RoundTripper
}

func (r *accountRecorder) client(t *testing.T) *http.Client {
	ca, err := os.ReadFile(shared.pebbleCA)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	r.next = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	return &http.Client{Transport: r}
}

func (r *accountRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/sign-me-up") {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		var jws struct{ Payload string }
		if err := json.Unmarshal(body, &jws); err == nil {
			p, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			r.mu.Lock()
			r.payloads = append(r.payloads, string(p))
			r.mu.Unlock()
		}
	}
	return r.next.RoundTrip(req)
}

func (r *accountRecorder) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.payloads...)
}

// noDNS is a DNS provider for an upstream client that never solves a challenge.
type noDNS struct{}

func (noDNS) Present(context.Context, string, string, string) error { return nil }
func (noDNS) CleanUp(context.Context, string, string, string) error { return nil }

// The zerossl preset against a CA requiring EAB (as ZeroSSL does): no certificate count limits, the
// upstream requests spaced; issuance works and only the request rate is exported as a limit.
func TestZeroSSLPreset(t *testing.T) {
	f := newFixture(t)
	dir := startPebbleEAB(t)
	csr := f.register("zerossl", testutil.ECKey(t), names...)
	m := f.start(func(c *config.Config) {
		c.UpstreamDirectory, c.UpstreamEABKID, c.UpstreamEABHMAC = dir, pebbleEABKID, pebbleEABHMAC
		c.RateLimits = "zerossl"
	})
	if code, body := m.postCert(t, csr, ""); code != http.StatusOK {
		t.Fatalf("certificate: %d %s\n%s", code, body, f.logs.String())
	}
	if !strings.Contains(f.logs.String(), `"preset":"zerossl","limits":"requests=5/s"`) {
		t.Fatalf("startup log does not show the preset\n%s", f.logs.String())
	}
	if n := promtest.CollectAndCount(m.Metrics.RateLimit); n != 1 {
		t.Fatalf("%d rate_limit series, want only requests", n)
	}
	if v := promtest.ToFloat64(m.Metrics.RateLimit.WithLabelValues("requests", "1s", "zerossl")); v != 5 {
		t.Fatalf("rate_limit requests = %v", v)
	}
}
