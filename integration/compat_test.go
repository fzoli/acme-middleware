//go:build integration

package integration

// Compatibility tests: real ACME clients (lego CLI, certbot, Traefik) in containers against the
// middleware, the middleware against Pebble. The containers reach the middleware on the host through
// testcontainers' host port access, over HTTPS with a test CA.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/fzoli/acme-middleware/internal/config"
	"github.com/fzoli/acme-middleware/internal/testutil"
)

const (
	legoImage    = "goacme/lego:v4.28.0" // the lego version of Traefik v3.6.1
	certbotImage = "certbot/certbot:v5.11.0"
	traefikImage = "traefik:v3.6.1"
)

// tlsInstance serves the middleware over HTTPS with a certificate for the container-side host name.
type tlsInstance struct {
	*instance
	caPEM []byte
	port  int
}

func (i *tlsInstance) directory() string {
	return fmt.Sprintf("https://%s:%d/acme/directory", testcontainers.HostInternal, i.port)
}

func startTLS(t *testing.T, f *fixture, mods ...func(*config.Config)) *tlsInstance {
	t.Helper()
	base := f.start(func(c *config.Config) {
		for _, mod := range mods {
			mod(c)
		}
	})
	base.srv.Close() // replace the default test server with one using our CA

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "middleware test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: testcontainers.HostInternal},
		DNSNames:    []string{testcontainers.HostInternal, "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca, srvKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(base.Handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvKey}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	base.srv = srv
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	return &tlsInstance{
		instance: base,
		caPEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		port:     port,
	}
}

func file(data []byte, path string, mode int64) testcontainers.ContainerFile {
	return testcontainers.ContainerFile{Reader: bytes.NewReader(data), ContainerFilePath: path, FileMode: mode}
}

// runToExit runs a client container to completion and returns it; the test fails on a non-zero exit.
func runToExit(t *testing.T, image string, m *tlsInstance, opts ...testcontainers.ContainerCustomizer) testcontainers.Container {
	t.Helper()
	ctx := context.Background()
	opts = append(opts,
		testcontainers.WithHostPortAccess(m.port),
		testcontainers.WithWaitStrategy(wait.ForExit().WithExitTimeout(3*time.Minute)),
	)
	c, err := testcontainers.Run(ctx, image, opts...)
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		if c != nil {
			if logs, lerr := c.Logs(ctx); lerr == nil {
				out, _ := io.ReadAll(logs)
				t.Fatalf("%s: %v\n%s", image, err, tail(out, 80))
			}
		}
		t.Fatal(err)
	}
	st, err := c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.ExitCode != 0 {
		logs, _ := c.Logs(ctx)
		out, _ := io.ReadAll(logs)
		t.Fatalf("%s exited with %d:\n%s", image, st.ExitCode, out)
	}
	return c
}

func readFile(t *testing.T, c testcontainers.Container, path string) []byte {
	t.Helper()
	rc, err := c.CopyFileFromContainer(context.Background(), path)
	if err != nil {
		t.Fatalf("copy %s: %v", path, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// lego CLI (v4.28, as in Traefik v3.6.1) with --csr; cold cache: the order waits in processing.
func TestCompatLegoCLI(t *testing.T) {
	f := newFixture(t)
	key := testutil.RSAKey(t)
	csr := f.register("example", key, names...)
	m := startTLS(t, f)

	c := runToExit(t, legoImage, m,
		testcontainers.WithFiles(file(csr, "/csr.pem", 0o644), file(m.caPEM, "/ca.pem", 0o644)),
		testcontainers.WithEnv(map[string]string{"LEGO_CA_CERTIFICATES": "/ca.pem"}),
		testcontainers.WithCmd("--server", m.directory(), "--accept-tos", "--email", "test@example.com",
			"--csr", "/csr.pem", "--path", "/data", "--http", "--http.port", ":5002", "run"),
	)
	chain := readFile(t, c, "/data/certificates/_.example.com.crt")
	checkLeaf(t, leafOf(t, chain), key)

	// Second run: served from the cache.
	c = runToExit(t, legoImage, m,
		testcontainers.WithFiles(file(csr, "/csr.pem", 0o644), file(m.caPEM, "/ca.pem", 0o644)),
		testcontainers.WithEnv(map[string]string{"LEGO_CA_CERTIFICATES": "/ca.pem"}),
		testcontainers.WithCmd("--server", m.directory(), "--accept-tos", "--email", "test@example.com",
			"--csr", "/csr.pem", "--path", "/data", "--http", "--http.port", ":5002", "run"),
	)
	if leafOf(t, readFile(t, c, "/data/certificates/_.example.com.crt")).SerialNumber.Cmp(leafOf(t, chain).SerialNumber) != 0 {
		t.Fatal("second run must get the cached certificate")
	}
	if n := m.count(t, "SELECT count(*) FROM certificates"); n != 1 {
		t.Fatalf("certificates = %d, want 1", n)
	}
}

// certbot certonly --csr (the only certbot mode that keeps the fixed key); cold cache.
func TestCompatCertbot(t *testing.T) {
	f := newFixture(t)
	key := testutil.RSAKey(t)
	csr := f.register("example", key, names...)
	m := startTLS(t, f)

	c := runToExit(t, certbotImage, m,
		testcontainers.WithFiles(file(csr, "/csr.pem", 0o644), file(m.caPEM, "/ca.pem", 0o644)),
		testcontainers.WithEnv(map[string]string{"REQUESTS_CA_BUNDLE": "/ca.pem"}),
		testcontainers.WithCmd("certonly", "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
			"--server", m.directory(), "--csr", "/csr.pem",
			"--manual", "--preferred-challenges", "dns", "--manual-auth-hook", "/bin/false",
			"--cert-path", "/out/cert.pem", "--fullchain-path", "/out/fullchain.pem", "--chain-path", "/out/chain.pem"),
	)
	checkLeaf(t, leafOf(t, readFile(t, c, "/out/fullchain.pem")), key)
}

// Traefik v3.6.1 with a preloaded acme.json (fixed key + a certificate inside the renewal window):
// at start-up Traefik renews through the middleware with the stored key and serves the new
// certificate as defaultGeneratedCert. The middleware cache is warm (the regular case).
func TestCompatTraefik(t *testing.T) {
	f := newFixture(t)
	key := testutil.RSAKey(t)
	csr := f.register("example", key, names...)
	m := startTLS(t, f)
	if code, body := m.postCert(t, csr, ""); code != http.StatusOK {
		t.Fatalf("warm-up: %d %s", code, body)
	}

	// Preloaded acme.json: the fixed key with an old certificate expiring tomorrow.
	old := selfSigned(t, key, names, time.Now().Add(24*time.Hour))
	acmeJSON, _ := json.Marshal(map[string]any{
		"mw": map[string]any{
			"Account": nil,
			"Certificates": []map[string]any{{
				"domain":      map[string]any{"main": names[0], "sans": names[1:]},
				"certificate": old,                     // []byte: base64 in JSON
				"key":         testutil.KeyPEM(t, key), // []byte: base64 in JSON
				"Store":       "default",
			}},
		},
	})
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
      storage: /store/acme.json
      keyType: RSA2048
      tlsChallenge: {}
`, m.directory())
	dynamic := fmt.Sprintf(`
tls:
  stores:
    default:
      defaultGeneratedCert:
        resolver: mw
        domain:
          main: %q
          sans: [%q]
http:
  routers:
    all:
      rule: PathPrefix(`+"`/`"+`)
      entryPoints: [websecure]
      service: noop@internal
      tls: {}
`, names[0], names[1])

	ctx := context.Background()
	c, err := testcontainers.Run(ctx, traefikImage,
		testcontainers.WithHostPortAccess(m.port),
		testcontainers.WithFiles(
			file([]byte(static), "/etc/traefik/traefik.yaml", 0o644),
			file([]byte(dynamic), "/etc/traefik/dynamic.yaml", 0o644),
			file(m.caPEM, "/ca.pem", 0o644),
			file(acmeJSON, "/store/acme.json", 0o600),
		),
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

	cached, err := m.Store.CurrentCertificate(ctx, m.Registry.Get().Entries()[0].KeyID)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Minute)
	for {
		leaf, err := servedLeaf(addr, "app.example.com")
		if err == nil && leaf.SerialNumber.Text(16) == cached.Serial {
			checkLeaf(t, leaf, key)
			break
		}
		if time.Now().After(deadline) {
			logs, _ := c.Logs(ctx)
			out, _ := io.ReadAll(logs)
			t.Fatalf("Traefik does not serve the middleware certificate (last: %v, err %v)\n%s", leafSerial(leaf), err, tail(out, 60))
		}
		time.Sleep(time.Second)
	}
	// The renewed certificate is stored by Traefik with the fixed key (Traefik writes acme.json async).
	var problem string
	for range 20 {
		problem = checkAcmeJSON(t, readFile(t, c, "/store/acme.json"), cached.Serial, key)
		if problem == "" {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if problem != "" {
		t.Fatal(problem)
	}
	if n := m.count(t, "SELECT count(*) FROM serve_log WHERE entrypoint = 'acme' AND result = 'served'"); n < 1 {
		t.Fatal("ACME serve not logged")
	}
}

func checkAcmeJSON(t *testing.T, data []byte, serial string, key crypto.Signer) string {
	var stored map[string]struct {
		Certificates []struct {
			Certificate []byte `json:"certificate"`
			Key         []byte `json:"key"`
		}
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		return err.Error()
	}
	certs := stored["mw"].Certificates
	if len(certs) != 1 {
		return fmt.Sprintf("acme.json has %d certificates, want 1", len(certs))
	}
	if got := leafOf(t, certs[0].Certificate).SerialNumber.Text(16); got != serial {
		return fmt.Sprintf("acme.json certificate %s, want the middleware's %s", got, serial)
	}
	stKey, err := certcrypto.ParsePEMPrivateKey(certs[0].Key)
	if err != nil {
		return "acme.json key: " + err.Error()
	}
	want, _ := x509.MarshalPKIXPublicKey(key.Public())
	got, _ := x509.MarshalPKIXPublicKey(stKey.Public())
	if !bytes.Equal(want, got) {
		return "acme.json key is not the fixed key"
	}
	return ""
}

func selfSigned(t *testing.T, key crypto.Signer, names []string, notAfter time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-89 * 24 * time.Hour), NotAfter: notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func servedLeaf(addr, sni string) (*x509.Certificate, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr,
		&tls.Config{ServerName: sni, InsecureSkipVerify: true}) //nolint:gosec // inspecting the served certificate only
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0], nil
}

func leafSerial(c *x509.Certificate) string {
	if c == nil {
		return "-"
	}
	return c.SerialNumber.Text(16)
}

func tail(b []byte, lines int) string {
	l := strings.Split(string(b), "\n")
	if len(l) > lines {
		l = l[len(l)-lines:]
	}
	return strings.Join(l, "\n")
}
