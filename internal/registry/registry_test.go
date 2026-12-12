package registry_test

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/fzoli/acme-middleware/internal/registry"
	"github.com/fzoli/acme-middleware/internal/testutil"
)

func TestLoadDirAndMatch(t *testing.T) {
	dir := t.TempDir()
	key := testutil.RSAKey(t)
	testutil.WriteFile(t, dir, "example.pem", testutil.CSRPEM(t, key, "*.example.com", "example.com"))
	testutil.WriteFile(t, dir, "ignored.txt", []byte("not a csr"))

	reg, err := registry.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Entries()) != 1 {
		t.Fatalf("entries = %d", len(reg.Entries()))
	}
	e := reg.Entries()[0]
	if got := e.SANKey(); got != "*.example.com,example.com" {
		t.Fatalf("SANs = %s", got)
	}

	parse := func(der []byte) *x509.CertificateRequest {
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		return csr
	}

	// Same key and names, different order and case: accepted.
	if got, err := reg.Match(parse(testutil.CSR(t, key, "EXAMPLE.com", "*.example.com")), false); err != nil || got != e {
		t.Fatalf("match: %v", err)
	}
	// Different names.
	if _, err := reg.Match(parse(testutil.CSR(t, key, "*.example.com")), false); !errors.Is(err, registry.ErrSANMismatch) {
		t.Fatalf("want SAN mismatch, got %v", err)
	}
	// Unknown key.
	if _, err := reg.Match(parse(testutil.CSR(t, testutil.RSAKey(t), "*.example.com", "example.com")), false); !errors.Is(err, registry.ErrUnknownKey) {
		t.Fatalf("want unknown key, got %v", err)
	}
	// Broken signature.
	der := testutil.CSR(t, key, "*.example.com", "example.com")
	der[len(der)-1] ^= 0xff
	if _, err := reg.Match(parse(der), false); !errors.Is(err, registry.ErrBadSignature) {
		t.Fatalf("want bad signature, got %v", err)
	}
}

func TestMaxKeysPerSANSet(t *testing.T) {
	dir := t.TempDir()
	for i, name := range []string{"a.pem", "b.pem", "c.pem"} {
		_ = i
		testutil.WriteFile(t, dir, name, testutil.CSRPEM(t, testutil.ECKey(t), "*.example.com", "example.com"))
	}
	if _, err := registry.LoadDir(dir); err != nil {
		t.Fatalf("3 keys must be accepted: %v", err)
	}
	testutil.WriteFile(t, dir, "d.pem", testutil.CSRPEM(t, testutil.ECKey(t), "example.com", "*.example.com"))
	if _, err := registry.LoadDir(dir); err == nil || !strings.Contains(err.Error(), "more than 3 keys") {
		t.Fatalf("4th key must be refused, got %v", err)
	}
}

func TestDuplicateKeyRefused(t *testing.T) {
	dir := t.TempDir()
	key := testutil.ECKey(t)
	testutil.WriteFile(t, dir, "a.pem", testutil.CSRPEM(t, key, "a.example.com"))
	testutil.WriteFile(t, dir, "b.pem", testutil.CSRPEM(t, key, "b.example.com"))
	if _, err := registry.LoadDir(dir); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("duplicate key must be refused, got %v", err)
	}
}

func TestHolderKeepsPreviousOnFailedReload(t *testing.T) {
	dir := t.TempDir()
	testutil.WriteFile(t, dir, "a.pem", testutil.CSRPEM(t, testutil.ECKey(t), "a.example.com"))
	h, err := registry.NewHolder(dir)
	if err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, dir, "broken.pem", []byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"))
	if err := h.Reload(); err == nil {
		t.Fatal("reload of a broken CSR must fail")
	}
	if len(h.Get().Entries()) != 1 {
		t.Fatal("previous registry must stay active")
	}
}

func TestKeyTypes(t *testing.T) {
	dir := t.TempDir()
	testutil.WriteFile(t, dir, "rsa.pem", testutil.CSRPEM(t, testutil.RSAKey(t), "rsa.example.com"))
	testutil.WriteFile(t, dir, "ec.pem", testutil.CSRPEM(t, testutil.ECKey(t), "ec.example.com"))
	if _, err := registry.LoadDir(dir); err != nil {
		t.Fatal(err)
	}
}

func TestNameSetMatch(t *testing.T) {
	dir := t.TempDir()
	fixed := testutil.ECKey(t)
	testutil.WriteFile(t, dir, "example.pem", testutil.CSRPEM(t, fixed, "*.example.com", "example.com"))
	testutil.WriteFile(t, dir, "example.names", []byte("# portal, rotating keys\n*.example.com, example.com\n"))
	testutil.WriteFile(t, dir, "wild.names", []byte("*.example.com\n"))
	reg, err := registry.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	parse := func(der []byte) *x509.CertificateRequest {
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		return csr
	}
	both := []string{"*.example.com", "example.com"}
	wild := []string{"*.example.com"}

	// Orders: a registered key's names for everyone, a name set only for authenticated clients.
	if !reg.Allows(both, false) || !reg.Allows(both, true) {
		t.Fatal("names of a registered key must be allowed")
	}
	if reg.Allows(wild, false) || !reg.Allows(wild, true) {
		t.Fatal("a name set must be allowed for authenticated clients only")
	}
	if reg.Allows([]string{"other.example.com"}, true) {
		t.Fatal("unregistered names must not be allowed")
	}
	if reg.FixedKeys(both) != 1 || reg.FixedKeys(wild) != 0 {
		t.Fatal("FixedKeys")
	}

	// The registered key: its own entry, authenticated or not.
	for _, authn := range []bool{false, true} {
		e, err := reg.Match(parse(testutil.CSR(t, fixed, both...)), authn)
		if err != nil || e.Dynamic || e.File != "example.pem" {
			t.Fatalf("registered key (authenticated=%v): %v %+v", authn, err, e)
		}
	}
	// A registered key is bound to its names, even when another name set would match.
	if _, err := reg.Match(parse(testutil.CSR(t, fixed, wild...)), true); !errors.Is(err, registry.ErrSANMismatch) {
		t.Fatalf("registered key with a name set's names: %v", err)
	}

	// Any other key: name sets only, authenticated only.
	other := testutil.RSAKey(t)
	if _, err := reg.Match(parse(testutil.CSR(t, other, wild...)), false); !errors.Is(err, registry.ErrNotAuthenticated) {
		t.Fatalf("unauthenticated name set request: %v", err)
	}
	e, err := reg.Match(parse(testutil.CSR(t, other, wild...)), true)
	if err != nil || !e.Dynamic || e.File != "wild.names" || e.SANKey() != "*.example.com" {
		t.Fatalf("authenticated name set request: %v %+v", err, e)
	}
	e, err = reg.Match(parse(testutil.CSR(t, other, "example.com", "*.example.com")), true)
	if err != nil || !e.Dynamic || e.File != "example.names" {
		t.Fatalf("name set with the names of a registered key: %v %+v", err, e)
	}
	if _, err := reg.Match(parse(testutil.CSR(t, other, "a.example.com")), true); !errors.Is(err, registry.ErrUnknownKey) {
		t.Fatalf("unregistered names: %v", err)
	}
	if _, ok := reg.ByKeyID(e.KeyID); ok {
		t.Fatal("a name set key must not become registered")
	}
}

func TestNameSetFiles(t *testing.T) {
	ns, err := registry.ParseNameSet("a.names", []byte("Example.com. *.example.com # comment\n\n*.example.com\n"))
	if err != nil || ns.SANKey() != "*.example.com,example.com" {
		t.Fatalf("parse: %v %v", err, ns)
	}
	for _, bad := range []string{"", "# only a comment\n", "*.*.example.com", "exa_mple.com", "com", "a..example.com", "-a.example.com"} {
		if _, err := registry.ParseNameSet("bad.names", []byte(bad)); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
	dir := t.TempDir()
	testutil.WriteFile(t, dir, "a.names", []byte("*.example.com"))
	testutil.WriteFile(t, dir, "b.names", []byte("*.EXAMPLE.com."))
	if _, err := registry.LoadDir(dir); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("duplicate name set must be refused, got %v", err)
	}
}
