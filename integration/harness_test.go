//go:build integration

// Package integration runs the middleware against Postgres, Pebble (Let's Encrypt's test CA) and
// pebble-challtestsrv (DNS mock), all started with testcontainers-go.
package integration

import (
	"bytes"
	"context"
	"crypto"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/fzoli/acme-middleware/internal/app"
	"github.com/fzoli/acme-middleware/internal/config"
	"github.com/fzoli/acme-middleware/internal/testutil"
)

const (
	pebbleImage = "ghcr.io/letsencrypt/pebble:latest"
	challImage  = "ghcr.io/letsencrypt/pebble-challtestsrv:latest"
	pgImage     = "postgres:17-alpine"
)

// env is the shared test infrastructure.
type env struct {
	network    *testcontainers.DockerNetwork
	adminDSN   string
	pebbleDir  string // directory URL reachable from the host
	pebbleCA   string // file with Pebble's HTTPS root
	challURL   string // challtestsrv management API reachable from the host
	challDNS   string // challtestsrv DNS host:port reachable from the host
	workDir    string
	dbCounter  atomic.Int32
	containers []testcontainers.Container
}

var shared *env

func TestMain(m *testing.M) {
	ctx := context.Background()
	e, err := startEnv(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "starting test environment:", err)
		if e != nil {
			e.stop(ctx)
		}
		os.Exit(1)
	}
	shared = e
	code := m.Run()
	e.stop(ctx)
	os.Exit(code)
}

func startEnv(ctx context.Context) (*env, error) {
	e := &env{}
	var err error
	if e.workDir, err = os.MkdirTemp("", "acme-middleware-it-"); err != nil {
		return nil, err
	}
	if e.network, err = network.New(ctx); err != nil {
		return e, err
	}

	pg, err := postgres.Run(ctx, pgImage,
		postgres.WithDatabase("postgres"), postgres.WithUsername("postgres"), postgres.WithPassword("postgres"),
		postgres.BasicWaitStrategies())
	if err != nil {
		return e, err
	}
	e.containers = append(e.containers, pg)
	if e.adminDSN, err = pg.ConnectionString(ctx, "sslmode=disable"); err != nil {
		return e, err
	}

	chall, err := testcontainers.Run(ctx, challImage,
		network.WithNetwork([]string{"challtestsrv"}, e.network),
		testcontainers.WithCmd("-management", ":8055", "-dnsserver", ":8053", "-defaultIPv4", "127.0.0.1",
			"-defaultIPv6", "", "-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""),
		testcontainers.WithExposedPorts("8055/tcp", "8053/udp"),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("8055/tcp")),
	)
	if err != nil {
		return e, err
	}
	e.containers = append(e.containers, chall)
	if e.challURL, err = endpoint(ctx, chall, "8055/tcp", "http"); err != nil {
		return e, err
	}
	if e.challDNS, err = endpoint(ctx, chall, "8053/udp", ""); err != nil {
		return e, err
	}

	pebble, err := testcontainers.Run(ctx, pebbleImage,
		network.WithNetwork([]string{"pebble"}, e.network),
		testcontainers.WithCmd("-config", "/test/config/pebble-config.json", "-dnsserver", "challtestsrv:8053"),
		testcontainers.WithEnv(map[string]string{"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "0"}),
		testcontainers.WithExposedPorts("14000/tcp"),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("14000/tcp")),
	)
	if err != nil {
		return e, err
	}
	e.containers = append(e.containers, pebble)
	host, err := endpoint(ctx, pebble, "14000/tcp", "")
	if err != nil {
		return e, err
	}
	// Pebble's HTTPS certificate is for "localhost" and "pebble".
	e.pebbleDir = "https://" + strings.Replace(host, "127.0.0.1", "localhost", 1) + "/dir"
	rc, err := pebble.CopyFileFromContainer(ctx, "/test/certs/pebble.minica.pem")
	if err != nil {
		return e, err
	}
	defer rc.Close()
	ca, err := io.ReadAll(rc)
	if err != nil {
		return e, err
	}
	e.pebbleCA = filepath.Join(e.workDir, "pebble-ca.pem")
	return e, os.WriteFile(e.pebbleCA, ca, 0o600)
}

func endpoint(ctx context.Context, c testcontainers.Container, port, scheme string) (string, error) {
	host, err := c.Host(ctx)
	if err != nil {
		return "", err
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	p, err := c.MappedPort(ctx, port)
	if err != nil {
		return "", err
	}
	if scheme == "" {
		return fmt.Sprintf("%s:%s", host, p.Port()), nil
	}
	return fmt.Sprintf("%s://%s:%s", scheme, host, p.Port()), nil
}

func (e *env) stop(ctx context.Context) {
	for _, c := range e.containers {
		_ = c.Terminate(ctx)
	}
	if e.network != nil {
		_ = e.network.Remove(ctx)
	}
	_ = os.RemoveAll(e.workDir)
}

// newDatabase creates an empty database for one test.
func (e *env) newDatabase(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	name := fmt.Sprintf("it_%d", e.dbCounter.Add(1))
	conn, err := pgx.Connect(ctx, e.adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	return strings.Replace(e.adminDSN, "/postgres?", "/"+name+"?", 1)
}

// fixture is one test's configuration: a CSR directory and an upstream account key.
type fixture struct {
	t          *testing.T
	dsn        string
	csrDir     string
	accountKey string
	logs       *syncBuffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	csrDir := filepath.Join(dir, "csr")
	if err := os.Mkdir(csrDir, 0o700); err != nil {
		t.Fatal(err)
	}
	return &fixture{
		t:          t,
		dsn:        shared.newDatabase(t),
		csrDir:     csrDir,
		accountKey: testutil.WriteFile(t, dir, "account.pem", testutil.KeyPEM(t, testutil.ECKey(t))),
		logs:       &syncBuffer{},
	}
}

// register writes a CSR for key and names into the CSR directory and returns its PEM.
func (f *fixture) register(name string, key crypto.Signer, names ...string) []byte {
	pemCSR := testutil.CSRPEM(f.t, key, names...)
	testutil.WriteFile(f.t, f.csrDir, name+".pem", pemCSR)
	return pemCSR
}

func (f *fixture) config() *config.Config {
	return &config.Config{
		ListenAddr:         "127.0.0.1:0",
		DatabaseURL:        f.dsn,
		CSRDir:             f.csrDir,
		CSRReload:          time.Minute,
		UpstreamDirectory:  shared.pebbleDir,
		UpstreamAccountKey: f.accountKey,
		UpstreamCAFile:     shared.pebbleCA,
		DNSProvider:        "challtestsrv",
		ChalltestsrvURL:    shared.challURL,
		DNSResolvers:       []string{shared.challDNS},
		DNSSkipPropagation: true,
		APIKeyRequired:     true,
		CheckInterval:      time.Hour,
		IssueTimeout:       2 * time.Minute,
		BackoffBase:        5 * time.Minute,
		BackoffMax:         time.Hour,
		LogLevel:           "debug",
	}
}

// instance is a running middleware.
type instance struct {
	*app.App
	srv *httptest.Server
}

// start builds the app and serves it on a local port. mod may adjust the configuration.
func (f *fixture) start(mod func(*config.Config)) *instance {
	f.t.Helper()
	cfg := f.config()
	if mod != nil {
		mod(cfg)
	}
	var out io.Writer = f.logs
	if os.Getenv("IT_LOG") != "" {
		out = io.MultiWriter(f.logs, os.Stderr)
	}
	log := slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a, err := app.Build(context.Background(), cfg, log)
	if err != nil {
		f.t.Fatal(err)
	}
	srv := httptest.NewTLSServer(a.Handler)
	f.t.Cleanup(func() {
		if f.t.Failed() && os.Getenv("IT_LOG") == "" {
			f.t.Logf("middleware log:\n%s", f.logs.String())
		}
		srv.Close()
		a.Close()
	})
	return &instance{App: a, srv: srv}
}

// postCert calls POST /cert.
func (i *instance) postCert(t *testing.T, csrPEM []byte, apiKey string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, i.srv.URL+"/cert", bytes.NewReader(csrPEM))
	if err != nil {
		t.Fatal(err)
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := i.srv.Client()
	client.Timeout = 3 * time.Minute
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func (i *instance) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := i.Store.Pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
