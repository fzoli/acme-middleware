//go:build integration

package integration

// Compatibility tests of name sets: Traefik and certbot configured the standard way (own keys, EAB,
// no preloaded acme.json, no --csr) against a middleware with only a *.names registration.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/fzoli/acme-middleware/internal/config"
	"github.com/fzoli/acme-middleware/internal/testutil"
)

const eabKID, eabHMAC = "portal", "c2VjcmV0LWtleS1mb3ItdGhlLW1pZGRsZXdhcmUtdGVzdHM"

// startNameSet starts a TLS middleware with a name set for names and the API key (optional, as next to
// registered keys).
func startNameSet(t *testing.T) *tlsInstance {
	t.Helper()
	f := newFixture(t)
	testutil.WriteFile(t, f.csrDir, "portal.names", []byte(strings.Join(names, "\n")+"\n"))
	return startTLS(t, f, func(c *config.Config) {
		c.APIKeyID, c.APIKey = eabKID, eabHMAC
		c.APIKeyRequired = false
	})
}

func sameKey(a, b crypto.PublicKey) bool {
	x, _ := x509.MarshalPKIXPublicKey(a)
	y, _ := x509.MarshalPKIXPublicKey(b)
	return bytes.Equal(x, y)
}

// Traefik v3.6.1, standard ACME resolver with EAB and its own key (EC256), empty storage: it obtains the
// name set certificate through the middleware. Renewal (simulated: the stored certificate expires
// tomorrow and the middleware's copy is past its renewal time) reuses Traefik's key and gets a new
// certificate, not the cached one.
func TestCompatTraefikNameSet(t *testing.T) {
	m := startNameSet(t)
	ctx := context.Background()

	static := fmt.Sprintf(`
entryPoints:
  websecure:
    address: ":8443"
providers:
  file:
    filename: /etc/traefik/dynamic.yaml
log:
  level: DEBUG
certificatesResolvers:
  mw:
    acme:
      caServer: %q
      caCertificates: ["/ca.pem"]
      email: acme@example.com
      storage: /etc/traefik/acme.json
      keyType: EC256
      eab:
        kid: %q
        hmacEncoded: %q
      tlsChallenge: {}
`, m.directory(), eabKID, eabHMAC)
	dynamic := fmt.Sprintf(`
http:
  routers:
    app:
      rule: Host(`+"`app.example.com`"+`)
      entryPoints: [websecure]
      service: noop@internal
      tls:
        certResolver: mw
        domains:
          - main: %q
            sans: [%q]
`, names[0], names[1])

	run := func(acmeJSON []byte) (testcontainers.Container, string) {
		t.Helper()
		files := []testcontainers.ContainerFile{
			file([]byte(static), "/etc/traefik/traefik.yaml", 0o644),
			file([]byte(dynamic), "/etc/traefik/dynamic.yaml", 0o644),
			file(m.caPEM, "/ca.pem", 0o644),
		}
		if acmeJSON != nil {
			files = append(files, file(acmeJSON, "/etc/traefik/acme.json", 0o600))
		}
		c, err := testcontainers.Run(ctx, traefikImage,
			testcontainers.WithHostPortAccess(m.port),
			testcontainers.WithFiles(files...),
			testcontainers.WithExposedPorts("8443/tcp"),
			testcontainers.WithWaitStrategy(wait.ForListeningPort("8443/tcp")),
		)
		if c != nil {
			t.Cleanup(func() { _ = c.Terminate(context.Background()) })
		}
		if err != nil {
			t.Fatal(err)
		}
		addr, err := endpoint(ctx, c, "8443/tcp", "")
		if err != nil {
			t.Fatal(err)
		}
		return c, addr
	}
	// waitServed waits until Traefik serves a middleware certificate other than notSerial.
	waitServed := func(c testcontainers.Container, addr, notSerial string) *x509.Certificate {
		t.Helper()
		deadline := time.Now().Add(2 * time.Minute)
		for {
			leaf, err := servedLeaf(addr, "app.example.com")
			if err == nil && leaf.SerialNumber.Text(16) != notSerial &&
				m.count(t, "SELECT count(*) FROM certificates WHERE serial = $1", leaf.SerialNumber.Text(16)) == 1 {
				return leaf
			}
			if time.Now().After(deadline) {
				logs, _ := c.Logs(ctx)
				out, _ := io.ReadAll(logs)
				t.Fatalf("Traefik does not serve a middleware certificate (last: %v, err %v)\n%s", leafSerial(leaf), err, tail(withoutServing(out), 80))
			}
			time.Sleep(time.Second)
		}
	}
	// storedKey waits until Traefik wrote the certificate of serial to acme.json and returns the file and
	// the stored key.
	storedKey := func(c testcontainers.Container, serial string) ([]byte, crypto.Signer) {
		t.Helper()
		var last string
		for range 40 {
			data := readFile(t, c, "/etc/traefik/acme.json")
			var stored map[string]struct {
				Certificates []struct {
					Certificate []byte `json:"certificate"`
					Key         []byte `json:"key"`
				}
			}
			if err := json.Unmarshal(data, &stored); err == nil && len(stored["mw"].Certificates) == 1 {
				ce := stored["mw"].Certificates[0]
				if leafOf(t, ce.Certificate).SerialNumber.Text(16) == serial {
					key, err := certcrypto.ParsePEMPrivateKey(ce.Key)
					if err != nil {
						t.Fatal(err)
					}
					return data, key
				}
			}
			last = string(data)
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("acme.json has no certificate %s:\n%s", serial, last)
		return nil, nil
	}

	// First start: Traefik generates its key and obtains the certificate.
	c, addr := run(nil)
	first := waitServed(c, addr, "")
	acmeJSON, key := storedKey(c, first.SerialNumber.Text(16))
	if !sameKey(first.PublicKey, key.Public()) {
		t.Fatal("served certificate is not for Traefik's own key")
	}
	_ = c.Terminate(ctx)

	// Time passes: Traefik's certificate expires tomorrow, the middleware's copy is past its renewal time.
	var doc map[string]map[string]any
	if err := json.Unmarshal(acmeJSON, &doc); err != nil {
		t.Fatal(err)
	}
	certs := doc["mw"]["Certificates"].([]any)
	certs[0].(map[string]any)["certificate"] = selfSigned(t, key, names, time.Now().Add(24*time.Hour))
	acmeJSON, _ = json.Marshal(doc)
	if _, err := m.Store.Pool.Exec(ctx, "UPDATE certificates SET renew_at = now() - interval '1 hour' WHERE serial = $1",
		first.SerialNumber.Text(16)); err != nil {
		t.Fatal(err)
	}

	// Restart: Traefik renews with its stored key and gets a new certificate.
	c, addr = run(acmeJSON)
	renewed := waitServed(c, addr, first.SerialNumber.Text(16))
	if !sameKey(renewed.PublicKey, key.Public()) {
		t.Fatal("renewal must reuse Traefik's key")
	}
	if _, k := storedKey(c, renewed.SerialNumber.Text(16)); !sameKey(k.Public(), key.Public()) {
		t.Fatal("acme.json key changed on renewal")
	}
	// With an email Traefik keeps its stored account across restarts.
	if n := m.count(t, "SELECT count(*) FROM acme_accounts"); n != 1 {
		t.Fatalf("accounts = %d, want 1 (Traefik's, reused after the restart)", n)
	}
	if n := m.count(t, "SELECT count(*) FROM acme_accounts WHERE eab_kid IS NULL"); n != 0 {
		t.Fatalf("accounts without EAB = %d, want 0", n)
	}
}

// certbot, standard certonly with EAB and its own key, then a forced renewal: certbot generates a new key
// (its default) and gets a certificate for it.
func TestCompatCertbotNameSet(t *testing.T) {
	m := startNameSet(t)
	common := fmt.Sprintf("--non-interactive --agree-tos --register-unsafely-without-email --server %s "+
		"--manual --preferred-challenges dns --manual-auth-hook /bin/true", m.directory())
	script := fmt.Sprintf("set -e; "+
		"certbot certonly %s --eab-kid %s --eab-hmac-key %s --cert-name portal -d '%s' -d '%s'; "+
		"certbot renew --force-renewal --non-interactive --no-random-sleep-on-renew",
		common, eabKID, eabHMAC, names[0], names[1])

	c := runToExit(t, certbotImage, m,
		testcontainers.WithFiles(file(m.caPEM, "/ca.pem", 0o644)),
		testcontainers.WithEnv(map[string]string{"REQUESTS_CA_BUNDLE": "/ca.pem"}),
		testcontainers.WithEntrypoint("/bin/sh", "-c", script),
	)
	var leaves []*x509.Certificate
	var keys []crypto.Signer
	for i := 1; i <= 2; i++ {
		leaf := leafOf(t, readFile(t, c, fmt.Sprintf("/etc/letsencrypt/archive/portal/fullchain%d.pem", i)))
		key, err := certcrypto.ParsePEMPrivateKey(readFile(t, c, fmt.Sprintf("/etc/letsencrypt/archive/portal/privkey%d.pem", i)))
		if err != nil {
			t.Fatal(err)
		}
		checkLeaf(t, leaf, key)
		if n := m.count(t, "SELECT count(*) FROM certificates WHERE serial = $1", leaf.SerialNumber.Text(16)); n != 1 {
			t.Fatalf("certificate %d is not from the middleware", i)
		}
		leaves, keys = append(leaves, leaf), append(keys, key)
	}
	if sameKey(keys[0].Public(), keys[1].Public()) {
		t.Fatal("certbot renewal must have used a new key")
	}
	if leaves[0].SerialNumber.Cmp(leaves[1].SerialNumber) == 0 {
		t.Fatal("renewal must give a new certificate")
	}
}

// withoutServing drops Traefik's per-handshake debug lines from a log.
func withoutServing(b []byte) []byte {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.Contains(l, "Serving default certificate") {
			out = append(out, l)
		}
	}
	return []byte(strings.Join(out, "\n"))
}
