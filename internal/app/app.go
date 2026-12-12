// Package app wires the middleware together.
package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/challenge/dnspersist01"
	"github.com/go-acme/lego/v5/providers/dns/acmedns"
	"github.com/go-acme/lego/v5/providers/dns/route53"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/fzoli/acme-middleware/internal/acmeserver"
	"github.com/fzoli/acme-middleware/internal/certapi"
	"github.com/fzoli/acme-middleware/internal/challtestsrv"
	"github.com/fzoli/acme-middleware/internal/config"
	"github.com/fzoli/acme-middleware/internal/issuer"
	"github.com/fzoli/acme-middleware/internal/metrics"
	"github.com/fzoli/acme-middleware/internal/registry"
	"github.com/fzoli/acme-middleware/internal/store"
	"github.com/fzoli/acme-middleware/internal/upstream"
)

// Version is set at build time.
var Version = "dev"

// App is a wired middleware instance.
type App struct {
	Cfg      *config.Config
	Log      *slog.Logger
	Store    *store.Store
	Registry *registry.Holder
	Upstream *upstream.Client
	Issuer   *issuer.Service
	Metrics  *metrics.Metrics
	Handler  http.Handler
	Mgmt     http.Handler
}

// Build connects to the database and the upstream CA and assembles the handlers.
func Build(ctx context.Context, cfg *config.Config, log *slog.Logger) (*App, error) {
	limits, err := RateLimits(cfg)
	if err != nil {
		return nil, err
	}
	reg, err := registry.NewHolder(cfg.CSRDir)
	if err != nil {
		return nil, fmt.Errorf("loading CSRs: %w", err)
	}
	st, err := store.Open(ctx, cfg.DatabaseURL, cfg.DatabasePassword)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	up, err := NewUpstream(ctx, cfg)
	if err != nil {
		st.Close()
		return nil, err
	}
	log.Info("upstream account ready", "directory", cfg.UpstreamDirectory, "account", up.AccountURL(), "ari", up.SupportsARI(), "eab", cfg.UpstreamEABKID != "", "challenge", cfg.Challenge)
	if issuer, ok := up.PersistIssuerDomainName(); ok {
		if issuer == "" {
			issuer = "<issuer-domain-name>"
		}
		log.Info("dns-persist-01: every name needs this TXT record at _validation-persist.<domain> (or at an ancestor, if the CA accepts that)",
			"value", upstream.PersistRecordValue(issuer, up.AccountURL()))
	}

	m := metrics.New()
	opts := issuer.DefaultOptions()
	opts.CheckInterval = cfg.CheckInterval
	opts.IssueTimeout = cfg.IssueTimeout
	opts.BackoffBase = cfg.BackoffBase
	opts.BackoffMax = cfg.BackoffMax
	opts.Limits = limits
	poolMax := int(st.Pool.Config().MaxConns)
	if opts.MaxIssuances, err = issuer.IssuanceSlots(poolMax, cfg.MaxParallelIssuances); err != nil {
		st.Close()
		return nil, err
	}
	log.Info("rate limits", "preset", limits.Preset, "limits", limits.String())
	log.Info("parallel issuances", "max", opts.MaxIssuances, "pool_max_conns", poolMax)
	iss := issuer.New(st, up, reg, m, log, opts)

	nonceKey, err := NonceKey(cfg)
	if err != nil {
		st.Close()
		return nil, err
	}
	acmeCfg := acmeserver.Config{BaseURL: cfg.PublicURL, EABRequired: cfg.APIKeyRequired, NonceKey: nonceKey}
	if cfg.APIKey != "" {
		key, _ := cfg.APIKeyBytes()
		acmeCfg.EAB = &acmeserver.EAB{KID: cfg.APIKeyID, Key: key}
	}
	mux := http.NewServeMux()
	acmeserver.New(acmeCfg, st, iss, reg, m, log).Register(mux)
	(&certapi.Handler{Issuer: iss, Reg: reg, APIKey: cfg.APIKey, APIKeyRequired: cfg.APIKeyRequired, Log: log}).Register(mux)

	mgmt := http.NewServeMux()
	mgmt.Handle("GET /metrics", promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{}))
	mgmt.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := st.Pool.Ping(r.Context()); err != nil {
			http.Error(w, "database: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})

	logRegistry(log, reg.Get())
	if len(reg.Get().NameSets()) > 0 && cfg.APIKey == "" {
		log.Warn("name sets are registered but no API key is set: no client can use them")
	}
	return &App{Cfg: cfg, Log: log, Store: st, Registry: reg, Upstream: up, Issuer: iss, Metrics: m, Handler: mux, Mgmt: mgmt}, nil
}

// NonceKey derives the key of the ACME anti-replay nonces from the upstream account key: the same in
// every instance of the deployment, with no extra secret to distribute.
func NonceKey(cfg *config.Config) ([]byte, error) {
	key, err := upstream.LoadAccountKey(cfg.UpstreamAccountKey)
	if err != nil {
		return nil, fmt.Errorf("ACME account key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("ACME account key: %w", err)
	}
	mac := hmac.New(sha256.New, der)
	mac.Write([]byte("acme-middleware nonce key v1"))
	return mac.Sum(nil), nil
}

// RateLimits are the defaults of the RATE_LIMITS preset (name set budget, upstream request spacing) with
// the numbers set in the configuration.
func RateLimits(cfg *config.Config) (issuer.RateLimits, error) {
	preset := cfg.RateLimits
	if preset == "" {
		preset = issuer.PresetLetsEncrypt
	}
	limits, err := issuer.PresetLimits(preset)
	if err != nil {
		return limits, fmt.Errorf("RATE_LIMITS: %w", err)
	}
	limits.Override(cfg.NameSetWeeklyLimit, cfg.UpstreamRequestsPerSecond)
	return limits, nil
}

// NewUpstream creates the upstream ACME client from the configuration.
func NewUpstream(ctx context.Context, cfg *config.Config) (*upstream.Client, error) {
	key, err := upstream.LoadAccountKey(cfg.UpstreamAccountKey)
	if err != nil {
		return nil, fmt.Errorf("ACME account key: %w", err)
	}
	limits, err := RateLimits(cfg)
	if err != nil {
		return nil, err
	}
	httpClient := &http.Client{Timeout: 30 * time.Second}
	if cfg.UpstreamCAFile != "" {
		pem, err := os.ReadFile(cfg.UpstreamCAFile)
		if err != nil {
			return nil, fmt.Errorf("ACME_CA_FILE: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ACME_CA_FILE has no certificates")
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig.RootCAs = pool
		httpClient.Transport = tr
	}

	var provider challenge.Provider
	switch {
	case cfg.Challenge == upstream.ChallengeDNSPersist01:
	case cfg.DNSProvider == "challtestsrv":
		provider = challtestsrv.New(cfg.ChalltestsrvURL)
	case cfg.DNSProvider == "acmedns":
		// Configured by lego's ACME_DNS_* variables. Pre-register every domain at acme-dns and keep the
		// accounts in the storage: for an unknown domain lego registers one and the issuance fails with
		// the CNAME to create.
		if provider, err = acmedns.NewDNSProvider(); err != nil {
			return nil, err
		}
	default:
		r53 := route53.NewDefaultConfig()
		r53.AccessKeyID, r53.SecretAccessKey = cfg.AWSAccessKeyID, cfg.AWSSecretAccessKey
		r53.Region = os.Getenv("AWS_REGION")
		if provider, err = route53.NewDNSProviderConfig(r53); err != nil {
			return nil, fmt.Errorf("route53: %w", err)
		}
	}
	if len(cfg.DNSResolvers) > 0 {
		opts := dns01.NewOptions()
		opts.RecursiveNameservers = cfg.DNSResolvers
		dns01.SetDefaultClient(dns01.NewClient(opts))
		popts := dnspersist01.NewOptions()
		popts.RecursiveNameservers = cfg.DNSResolvers
		dnspersist01.SetDefaultClient(dnspersist01.NewClient(popts))
	}
	var dnsOpts []dns01.ChallengeOption
	if cfg.DNSSkipPropagation {
		dnsOpts = append(dnsOpts, dns01.PropagationWait(0, true))
	}
	return upstream.New(ctx, upstream.Config{
		DirectoryURL: cfg.UpstreamDirectory,
		AccountKey:   key,
		Email:        cfg.UpstreamEmail,
		Profile:      cfg.UpstreamProfile,
		EABKID:       cfg.UpstreamEABKID,
		EABHMAC:      cfg.UpstreamEABHMAC,
		HTTPClient:   upstream.Paced(httpClient, limits.RequestsPerSecond),
		UserAgent:    "acme-middleware/" + Version,
		DNSProvider:  provider,
		DNSOptions:   dnsOpts,
		Challenge:    cfg.Challenge,

		PersistIssuerDomainName: cfg.PersistIssuerDomainName,
	})
}

// WatchRegistry reloads the CSR directory when its contents change (polled) or on the reload channel
// (SIGHUP). A failed reload keeps the previous registry.
func (a *App) WatchRegistry(ctx context.Context, reload <-chan struct{}) {
	t := time.NewTicker(a.Cfg.CSRReload)
	defer t.Stop()
	last := dirSignature(a.Cfg.CSRDir)
	for {
		forced := false
		select {
		case <-ctx.Done():
			return
		case <-reload:
			forced = true
		case <-t.C:
		}
		sig := dirSignature(a.Cfg.CSRDir)
		if !forced && sig == last {
			continue
		}
		last = sig
		if err := a.Registry.Reload(); err != nil {
			a.Metrics.ReloadFailures.Inc()
			a.Log.Error("CSR reload failed, keeping the previous registry", "error", err)
			continue
		}
		logRegistry(a.Log, a.Registry.Get())
		// New registrations get their first certificate right away.
		a.Issuer.Tick(ctx)
	}
}

func logRegistry(log *slog.Logger, r *registry.Registry) {
	for _, e := range r.Entries() {
		log.Info("registered CSR", "file", e.File, "key", e.ShortKeyID(), "names", e.SANKey())
	}
	for _, ns := range r.NameSets() {
		log.Info("registered name set", "file", ns.File, "names", ns.SANKey())
	}
}

func dirSignature(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "error:" + err.Error()
	}
	var parts []string
	for _, e := range entries {
		info, err := os.Stat(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s:%d:%d", e.Name(), info.Size(), info.ModTime().UnixNano()))
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

// Close releases resources.
func (a *App) Close() { a.Store.Close() }
