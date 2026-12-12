//go:build integration

package integration

import (
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fzoli/acme-middleware/internal/testutil"
)

// contrib/fetch-cert.sh: installs the certificate, runs the hook only when it changed.
func TestContribFetchCert(t *testing.T) {
	f := newFixture(t)
	csr := f.register("example", testutil.ECKey(t), names...)
	m := f.start(nil)

	dir := t.TempDir()
	csrFile := testutil.WriteFile(t, dir, "site.csr", csr)
	ca := testutil.WriteFile(t, dir, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.srv.Certificate().Raw}))
	out := filepath.Join(dir, "site.crt")
	marker := filepath.Join(dir, "hook-ran")

	run := func() string {
		cmd := exec.Command("../contrib/fetch-cert.sh", "-u", m.srv.URL, "-c", csrFile, "-o", out, "-x", "echo x >> "+marker)
		cmd.Env = append(os.Environ(), "CURL_CA_BUNDLE="+ca)
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("fetch-cert.sh: %v\n%s", err, b)
		}
		return string(b)
	}
	if o := run(); !strings.Contains(o, "certificate updated") {
		t.Fatalf("first run: %s", o)
	}
	leafOf(t, mustRead(t, out))
	if o := run(); o != "" {
		t.Fatalf("second run must be silent (no change): %q", o)
	}
	if hooks := strings.Count(string(mustRead(t, marker)), "x"); hooks != 1 {
		t.Fatalf("hook ran %d times, want 1", hooks)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
