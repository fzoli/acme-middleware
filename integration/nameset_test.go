//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/registration"

	"github.com/fzoli/acme-middleware/internal/config"
	"github.com/fzoli/acme-middleware/internal/testutil"
)

// dns01Lock is the issuer's advisory lock key of a DNS-01 record (internal/issuer lockKeys).
func dns01Lock(record string) int64 {
	sum := sha256.Sum256([]byte("acme-middleware:dns01:" + record))
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

// A name set next to a registered key with the same names, optional API key: clients without it get
// only the registered key; authenticated clients any key. An issuance waits while another one holds the
// DNS-01 record of the names, and the weekly name set budget keeps room for the registered key.
func TestNameSets(t *testing.T) {
	const kid, hmacKey = "portal", "c2VjcmV0LWtleS1mb3ItdGhlLW1pZGRsZXdhcmUtdGVzdHM"
	f := newFixture(t)
	fixed := testutil.ECKey(t)
	fixedCSR := f.register("example", fixed, names...)
	testutil.WriteFile(t, f.csrDir, "portal.names", []byte("# any key, authenticated clients\n"+strings.Join(names, "\n")+"\n"))
	m := f.start(func(c *config.Config) {
		c.APIKeyID, c.APIKey = kid, hmacKey
		c.APIKeyRequired = false
		c.NameSetWeeklyLimit = 6 // 1 kept for the registered key: name set keys get certificates while < 5
	})
	ctx := context.Background()

	// Without the API key: the registered key is served, any other key refused.
	if code, body := m.postCert(t, fixedCSR, ""); code != http.StatusOK {
		t.Fatalf("registered key without API key: %d %s", code, body)
	}
	if code, body := m.postCert(t, testutil.CSRPEM(t, testutil.ECKey(t), names...), ""); code != http.StatusForbidden ||
		!strings.Contains(string(body), "authenticated") {
		t.Fatalf("other key without API key: %d %s", code, body)
	}
	plain := legoClient(t, m)
	if _, err := plain.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true}); err != nil {
		t.Fatalf("account without EAB: %v", err)
	}
	if _, err := obtain(t, plain, fixed, names...); err != nil {
		t.Fatalf("registered key, account without EAB: %v", err)
	}
	if _, err := obtain(t, plain, testutil.RSAKey(t), names...); err == nil || !strings.Contains(err.Error(), "authenticated") {
		t.Fatalf("other key, account without EAB: %v", err)
	}

	// With the API key, while another issuance holds the DNS-01 record of the names: the request waits.
	tx, err := m.Store.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", dns01Lock("_acme-challenge.example.com")); err != nil {
		t.Fatal(err)
	}
	k1 := testutil.RSAKey(t)
	type result struct {
		code int
		body []byte
	}
	done := make(chan result, 1)
	go func() {
		code, body := m.postCert(t, testutil.CSRPEM(t, k1, names...), hmacKey)
		done <- result{code, body}
	}()
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(f.logs.String(), `"msg":"waiting for a running issuance of the same names"`) {
		if time.Now().After(deadline) {
			t.Fatal("the issuance did not wait for the held DNS-01 lock")
		}
		time.Sleep(200 * time.Millisecond)
	}
	select {
	case r := <-done:
		t.Fatalf("finished while the lock was held: %d %s", r.code, r.body)
	case <-time.After(3 * time.Second):
	}
	_ = tx.Rollback(ctx)
	r := <-done
	if r.code != http.StatusOK {
		t.Fatalf("name set key with API key: %d %s", r.code, r.body)
	}
	first := leafOf(t, r.body)
	checkLeaf(t, first, k1)

	// ACME with the EAB: another key gets its own certificate, the first one is served from the cache.
	authn := legoClient(t, m)
	if _, err := authn.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{
		TermsOfServiceAgreed: true, Kid: kid, HmacEncoded: hmacKey}); err != nil {
		t.Fatalf("account with EAB: %v", err)
	}
	k2 := testutil.ECKey(t)
	res, err := obtain(t, authn, k2, names...)
	if err != nil {
		t.Fatalf("name set key, EAB account: %v", err)
	}
	checkLeaf(t, leafOf(t, res.Certificate), k2)
	if res, err = obtain(t, authn, k1, names...); err != nil {
		t.Fatalf("name set key again: %v", err)
	}
	if leafOf(t, res.Certificate).SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatal("a name set key with a valid certificate must be served from the cache")
	}

	// Past its renewal time a name set key asks for a new certificate: it waits for it, no stale answer.
	if _, err := m.Store.Pool.Exec(ctx, "UPDATE certificates SET renew_at = now() - interval '1 hour' WHERE serial = $1",
		first.SerialNumber.Text(16)); err != nil {
		t.Fatal(err)
	}
	if res, err = obtain(t, authn, k1, names...); err != nil {
		t.Fatalf("name set key past its renewal time: %v", err)
	}
	renewed := leafOf(t, res.Certificate)
	checkLeaf(t, renewed, k1)
	if renewed.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatal("a name set key past its renewal time must get a new certificate")
	}

	// k1's renewal replaced its own certificate.
	if n := m.count(t, "SELECT count(*) FROM certificates WHERE names = $1 AND replaces IS NOT NULL", strings.Join(names, ",")); n != 1 {
		t.Fatalf("replacing renewals = %d, want 1", n)
	}
	// Budget: 4 certificates of the names this week (registered key, k1, k2, k1 renewed), budget 6 with 1
	// kept: one more name set key, then refused.
	if code, body := m.postCert(t, testutil.CSRPEM(t, testutil.ECKey(t), names...), hmacKey); code != http.StatusOK {
		t.Fatalf("last slot of the name set budget: %d %s", code, body)
	}
	if _, err := obtain(t, authn, testutil.ECKey(t), names...); err == nil || !strings.Contains(err.Error(), "rateLimited") {
		t.Fatalf("over the name set budget (ACME): %v", err)
	}
	if code, body := m.postCert(t, testutil.CSRPEM(t, testutil.ECKey(t), names...), hmacKey); code != http.StatusTooManyRequests {
		t.Fatalf("over the name set budget (POST /cert): %d %s", code, body)
	}
	if n := m.count(t, "SELECT count(*) FROM certificates WHERE names = $1", strings.Join(names, ",")); n != 5 {
		t.Fatalf("certificates = %d, want 5", n)
	}
	// The registered key still renews: its certificate is cached, the budget only limits name set keys.
	if code, body := m.postCert(t, fixedCSR, ""); code != http.StatusOK {
		t.Fatalf("registered key after the budget: %d %s", code, body)
	}
}
