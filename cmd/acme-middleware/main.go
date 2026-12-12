// Command acme-middleware is an ACME cache: an ACME server towards the clients, an ACME client
// towards Let's Encrypt, issuing one certificate per registered key and serving it from its cache.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fzoli/acme-middleware/internal/app"
	"github.com/fzoli/acme-middleware/internal/config"
	"github.com/fzoli/acme-middleware/internal/dbq"
	"github.com/fzoli/acme-middleware/internal/pemutil"
	"github.com/fzoli/acme-middleware/internal/registry"
	"github.com/fzoli/acme-middleware/internal/store"
)

func main() {
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "revoke":
		err = revoke(args)
	case "inspect-csr":
		err = inspectCSR(args)
	case "healthcheck":
		err = healthcheck()
	case "version":
		fmt.Println(app.Version)
	default:
		err = fmt.Errorf("unknown command %q (serve, revoke, inspect-csr, healthcheck, version)", cmd)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}

func serve() error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel)
	slog.SetDefault(log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	a, err := app.Build(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer a.Close()

	reload := make(chan struct{}, 1)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			select {
			case reload <- struct{}{}:
			default:
			}
		}
	}()
	go a.WatchRegistry(ctx, reload)
	go a.Issuer.Run(ctx)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           a.Handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		// POST /cert may wait for a whole issuance.
		WriteTimeout: cfg.IssueTimeout + time.Minute,
		IdleTimeout:  2 * time.Minute,
	}
	mgmt := &http.Server{Addr: cfg.ManagementAddr, Handler: a.Mgmt, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 2)
	go func() { errc <- srv.ListenAndServe() }()
	go func() { errc <- mgmt.ListenAndServe() }()
	log.Info("acme-middleware started", "version", app.Version, "listen", cfg.ListenAddr, "management", cfg.ManagementAddr)

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = mgmt.Shutdown(sctx)
	return srv.Shutdown(sctx)
}

// healthcheck probes the management listener of the running server (for container health checks; the
// image has no shell or curl).
func healthcheck() error {
	addr := os.Getenv("MANAGEMENT_ADDR")
	if addr == "" {
		addr = ":8081"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", resp.Status)
	}
	return nil
}

// revoke revokes certificates upstream with the account key: one by serial, or every live certificate
// of a key (key rotation, leaked key).
func revoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	serial := fs.String("serial", "", "certificate serial number (hex)")
	keyID := fs.String("key", "", "key id (hex SHA-256 of the SubjectPublicKeyInfo, see inspect-csr): revoke all its live certificates")
	reason := fs.Int("reason", -1, "RFC 5280 reason code (1 = keyCompromise, 4 = superseded, 5 = cessationOfOperation)")
	_ = fs.Parse(args)
	if (*serial == "") == (*keyID == "") {
		return errors.New("give exactly one of -serial or -key")
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DatabaseURL, cfg.DatabasePassword)
	if err != nil {
		return err
	}
	defer st.Close()

	var certs []dbq.Certificate
	if *serial != "" {
		n, ok := new(big.Int).SetString(strings.ToLower(strings.ReplaceAll(*serial, ":", "")), 16)
		if !ok {
			return errors.New("serial must be hex")
		}
		c, err := st.GetCertificateBySerial(ctx, n.Text(16))
		if err != nil {
			return fmt.Errorf("certificate %s: %w", *serial, err)
		}
		certs = append(certs, c)
	} else {
		if certs, err = st.ListLiveCertificatesForKey(ctx, *keyID); err != nil {
			return err
		}
		if len(certs) == 0 {
			return fmt.Errorf("no live certificate for key %s", *keyID)
		}
	}
	up, err := app.NewUpstream(ctx, cfg)
	if err != nil {
		return err
	}
	var r *uint
	if *reason >= 0 {
		v := uint(*reason)
		r = &v
	}
	for _, c := range certs {
		leaf, err := pemutil.Leaf([]byte(c.ChainPem))
		if err != nil {
			return err
		}
		if err := up.Revoke(ctx, leaf, r); err != nil {
			return fmt.Errorf("revoking %s: %w", c.Serial, err)
		}
		if err := st.MarkCertificateRevoked(ctx, c.ID); err != nil {
			return err
		}
		fmt.Printf("revoked %s (key %s, expires %s)\n", c.Serial, c.KeyID[:16], c.NotAfter.Time.Format(time.RFC3339))
	}
	return nil
}

// inspectCSR prints the key id and names of CSR files (and the names of *.names files), with the same
// checks as the registry.
func inspectCSR(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: inspect-csr <csr.pem|set.names>...")
	}
	for _, f := range args {
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if strings.HasSuffix(f, ".names") {
			ns, err := registry.ParseNameSet(f, data)
			if err != nil {
				return err
			}
			fmt.Printf("%s	key=any (authenticated clients)	names=%s\n", f, ns.SANKey())
			continue
		}
		e, err := registry.ParseEntry(f, data)
		if err != nil {
			return err
		}
		fmt.Printf("%s\tkey=%s\tnames=%s\n", f, e.KeyID, e.SANKey())
	}
	return nil
}
