//go:build integration

package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/fzoli/acme-middleware/internal/config"
	"github.com/fzoli/acme-middleware/internal/testutil"
	"github.com/fzoli/acme-middleware/internal/upstream"
)

// pebbleIssuer is Pebble's default CAA identity, its dns-persist-01 issuer-domain-name.
const pebbleIssuer = "pebble.letsencrypt.org"

// setTXT sets (value != "") or clears a TXT record in challtestsrv.
func setTXT(t *testing.T, host, value string) {
	t.Helper()
	path, body := "/set-txt", map[string]string{"host": host, "value": value}
	if value == "" {
		path, body = "/clear-txt", map[string]string{"host": host}
	}
	b, _ := json.Marshal(body)
	resp, err := http.Post(shared.challURL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("challtestsrv %s: %s", path, resp.Status)
	}
}

func persistConfig(c *config.Config) {
	c.Challenge = upstream.ChallengeDNSPersist01
	c.PersistIssuerDomainName = pebbleIssuer
	c.ChalltestsrvURL = "http://127.0.0.1:1" // no DNS writes: dns-01 would fail
}

// dns-persist-01 (draft 01, Pebble): one record of the account issues the wildcard and the apex; without
// it the issuance fails before answering the challenge, naming the record to publish.
func TestDNSPersist01(t *testing.T) {
	t.Run("record published", func(t *testing.T) {
		f := newFixture(t)
		key := testutil.ECKey(t)
		csr := f.register("persist", key, "*.persist.test", "persist.test")
		m := f.start(persistConfig)

		host := "_validation-persist.persist.test."
		setTXT(t, host, upstream.PersistRecordValue(pebbleIssuer, m.Upstream.AccountURL()))
		t.Cleanup(func() { setTXT(t, host, "") })

		code, body := m.postCert(t, csr, "")
		if code != http.StatusOK {
			t.Fatalf("POST /cert: %d %s\n%s", code, body, f.logs)
		}
		leaf := leafOf(t, body)
		if got := strings.Join(leaf.DNSNames, ","); got != "*.persist.test,persist.test" && got != "persist.test,*.persist.test" {
			t.Fatalf("names = %v", leaf.DNSNames)
		}
	})

	t.Run("record of another account", func(t *testing.T) {
		f := newFixture(t)
		csr := f.register("persist", testutil.ECKey(t), "*.persist-other.test", "persist-other.test")
		m := f.start(persistConfig)

		host := "_validation-persist.persist-other.test."
		setTXT(t, host, upstream.PersistRecordValue(pebbleIssuer, m.Upstream.AccountURL()+"0"))
		t.Cleanup(func() { setTXT(t, host, "") })

		code, body := m.postCert(t, csr, "")
		if code != http.StatusBadGateway {
			t.Fatalf("POST /cert: %d %s", code, body)
		}
		want := "publish " + host + " TXT \"" + upstream.PersistRecordValue(pebbleIssuer, m.Upstream.AccountURL()) + "\""
		if !strings.Contains(strings.ReplaceAll(f.logs.String(), `\"`, `"`), want) {
			t.Fatalf("logs must name the record (%s):\n%s", want, f.logs)
		}
		if n := m.count(t, "SELECT count(*) FROM certificates"); n != 0 {
			t.Fatalf("certificates = %d, want 0", n)
		}
	})
}
