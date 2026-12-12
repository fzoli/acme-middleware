// Package issuer is the certificate cache: it serves stored certificates and obtains new ones from the
// upstream CA, at most one issuance per DNS-01 record name at a time across all instances.
//
// issuer.go: the service and its cache API (Get, Peek, Kick); issue.go: one issuance under the name
// locks; plan.go: what an issuance asks for ("replaces", order kind) and the rate limit check;
// renew.go: renewal times and the proactive loop (renewal, ARI, metrics, cleanup); limits.go: the
// rate limit presets.
package issuer

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/fzoli/acme-middleware/internal/dbq"
	"github.com/fzoli/acme-middleware/internal/metrics"
	"github.com/fzoli/acme-middleware/internal/registry"
	"github.com/fzoli/acme-middleware/internal/store"
	"github.com/fzoli/acme-middleware/internal/upstream"
)

// Upstream is the part of the upstream client the issuer uses.
type Upstream interface {
	Issue(ctx context.Context, req upstream.Request) ([]byte, error)
	GetRenewalInfo(ctx context.Context, leaf *x509.Certificate) (*upstream.RenewalInfo, error)
	SupportsARI() bool
}

// Options tune the issuer.
type Options struct {
	// IssueTimeout bounds one issuance, including waiting for another instance's lock.
	IssueTimeout time.Duration
	// LockPoll is how often a waiting instance retries the per-key lock.
	LockPoll time.Duration
	// BackoffBase and BackoffMax: after n consecutive failures no new attempt is made for
	// min(BackoffBase * 2^(n-1), BackoffMax); requests in that time get the last error.
	BackoffBase time.Duration
	BackoffMax  time.Duration
	// CheckInterval is the period of the proactive renewal / ARI / cleanup loop.
	CheckInterval time.Duration
	// ARIDefaultRetry is used when the CA gives no Retry-After for renewalInfo.
	ARIDefaultRetry time.Duration
	// Retention of expired certificates, orders and the serving log.
	CertRetention, ServeLogRetention time.Duration
	// OrderRetention keeps the upstream order audit log (upstream_orders).
	OrderRetention time.Duration
	// MaxIssuances bounds the issuances of this instance that run at once (IssuanceSlots). 0: the default
	// of IssuanceSlots.
	MaxIssuances int
	// Limits are the name set budget and the upstream request spacing (a preset, limits.go).
	Limits RateLimits
}

// DefaultOptions are the production defaults.
func DefaultOptions() Options {
	return Options{
		IssueTimeout:      10 * time.Minute,
		LockPoll:          2 * time.Second,
		BackoffBase:       5 * time.Minute,
		BackoffMax:        6 * time.Hour,
		CheckInterval:     time.Minute,
		ARIDefaultRetry:   6 * time.Hour,
		CertRetention:     30 * 24 * time.Hour,
		OrderRetention:    90 * 24 * time.Hour,
		ServeLogRetention: 90 * 24 * time.Hour,
		Limits:            must(PresetLimits(PresetLetsEncrypt)),
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// Service is the certificate cache.
type Service struct {
	store   *store.Store
	up      Upstream
	reg     *registry.Holder
	metrics *metrics.Metrics
	log     *slog.Logger
	opts    Options
	flights singleflight.Group
	// slots holds one token per running issuance (Options.MaxIssuances).
	slots chan struct{}
	now   func() time.Time
}

// New creates the service.
func New(st *store.Store, up Upstream, reg *registry.Holder, m *metrics.Metrics, log *slog.Logger, opts Options) *Service {
	// Only the limits in force: a missing series keeps the panels empty instead of comparing with 0.
	m.RateLimit.Reset()
	if opts.Limits.NameSetWeekly > 0 {
		m.RateLimit.WithLabelValues(limitNames, "7d", opts.Limits.Preset).Set(float64(opts.Limits.NameSetWeekly))
	}
	if opts.Limits.RequestsPerSecond > 0 {
		m.RateLimit.WithLabelValues("requests", "1s", opts.Limits.Preset).Set(float64(opts.Limits.RequestsPerSecond))
	}
	if opts.Limits.DomainWeekly > 0 {
		m.RateLimit.WithLabelValues("domain", "7d", opts.Limits.Preset).Set(float64(opts.Limits.DomainWeekly))
	}
	if opts.Limits.AccountOrders > 0 {
		m.RateLimit.WithLabelValues("account", fmt.Sprintf("%.0fh", opts.Limits.AccountWindow.Hours()), opts.Limits.Preset).Set(float64(opts.Limits.AccountOrders))
	}
	if opts.MaxIssuances <= 0 {
		opts.MaxIssuances, _ = IssuanceSlots(int(st.Pool.Config().MaxConns), 0)
	}
	return &Service{store: st, up: up, reg: reg, metrics: m, log: log, opts: opts,
		slots: make(chan struct{}, opts.MaxIssuances), now: time.Now}
}

// requestConns are the database connections kept free of issuances: for the requests, the proactive loop
// and the health check. Their queries take milliseconds and queue in the pool, so a few suffice whatever
// the traffic.
const requestConns = 2

// IssuanceSlots is the number of issuances an instance runs at once. Each holds a database connection for
// its whole duration (the transaction of its name locks, minutes with DNS-01): without a bound a few
// concurrent issuances take the whole pool and the requests and the health check starve. configured 0:
// the pool size minus requestConns, at least 1; a configured number must leave at least one connection.
func IssuanceSlots(poolMax, configured int) (int, error) {
	if configured <= 0 {
		return max(poolMax-requestConns, 1), nil
	}
	if configured > poolMax-1 {
		return 0, fmt.Errorf("MAX_PARALLEL_ISSUANCES=%d leaves no database connection for requests (pool_max_conns=%d): at most %d",
			configured, poolMax, max(poolMax-1, 0))
	}
	return configured, nil
}

// IssueError is a real upstream issuance failure (its message is the CA's problem detail), or a rate
// limit refusal.
type IssueError struct {
	Msg string
	// Until is set when the error is replayed during the backoff period.
	Until time.Time
	// RateLimited: refused by the name set budget or by the CA's rate limits; RetryAt is when the next
	// attempt comes (for the clients' Retry-After).
	RateLimited bool
	RetryAt     time.Time
}

// The prefixes mark a stored rate limit refusal (issuance_state keeps only the message).
const (
	rateLimitedByBudget = "rate limited by the middleware's name set budget: "
	rateLimitedByCA     = "rate limited by the upstream CA: "
)

func storedIssueError(msg string, until time.Time) *IssueError {
	limited := strings.HasPrefix(msg, rateLimitedByBudget) || strings.HasPrefix(msg, rateLimitedByCA) ||
		strings.HasPrefix(msg, "rate limited by the middleware: ") // stored by an earlier version
	ie := &IssueError{Msg: msg, Until: until, RateLimited: limited}
	if limited {
		ie.RetryAt = until
	}
	return ie
}

func (e *IssueError) Error() string {
	if !e.Until.IsZero() {
		return fmt.Sprintf("certificate issuance failed (no retry before %s): %s", e.Until.UTC().Format(time.RFC3339), e.Msg)
	}
	return "certificate issuance failed: " + e.Msg
}

// Get returns a valid certificate for a key. For a registered key a stored certificate is returned even
// past its renewal time (a renewal is started in the background; normally the proactive loop renewed it
// already). Without one, and for a name set key past the renewal time (nothing renews those but the
// client's request: it asks for a new one), the call waits for the issuance.
func (s *Service) Get(ctx context.Context, e *registry.Entry) (*dbq.Certificate, error) {
	c, err := s.store.CurrentCertificate(ctx, e.KeyID)
	if err == nil && s.serveStored(e, &c) {
		return &c, nil
	}
	if err != nil && !store.IsNotFound(err) {
		return nil, err
	}
	select {
	case r := <-s.start(e):
		if r.Err != nil {
			return nil, r.Err
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c, err = s.store.CurrentCertificate(ctx, e.KeyID)
	if err != nil {
		if store.IsNotFound(err) {
			return nil, errors.New("no certificate after issuance")
		}
		return nil, err
	}
	return &c, nil
}

// serveStored decides whether a stored certificate answers a request: always before its renewal time;
// after it only for registered keys (stale-while-renewing, the renewal is started). A name set key past
// the renewal time gets a new certificate instead.
func (s *Service) serveStored(e *registry.Entry, c *dbq.Certificate) bool {
	if !s.needsRenewal(c) {
		return true
	}
	if e.Dynamic {
		return false
	}
	s.Kick(e)
	return true
}

// Peek is the non-blocking variant for the ACME server: it returns the current certificate, or starts
// (or joins) an issuance and returns nil. failure is the last issuance error if it happened after since.
func (s *Service) Peek(ctx context.Context, e *registry.Entry, since time.Time) (cert *dbq.Certificate, failure error, err error) {
	c, err := s.store.CurrentCertificate(ctx, e.KeyID)
	if err == nil && s.serveStored(e, &c) {
		return &c, nil, nil
	}
	if err != nil && !store.IsNotFound(err) {
		return nil, nil, err
	}
	st, err := s.store.GetIssuanceState(ctx, e.KeyID)
	if err != nil && !store.IsNotFound(err) {
		return nil, nil, err
	}
	if err == nil && st.LastErrorAt.Valid && st.LastError != nil && !st.LastErrorAt.Time.Before(since) {
		// The attempt that ran for this request failed; report it instead of starting another.
		return nil, storedIssueError(*st.LastError, time.Time{}), nil
	}
	if err == nil && st.BackoffUntil.Valid && s.now().Before(st.BackoffUntil.Time) && st.LastError != nil {
		return nil, storedIssueError(*st.LastError, st.BackoffUntil.Time), nil
	}
	s.Kick(e)
	return nil, nil, nil
}

// Kick starts an issuance for the key in the background unless one is already running in this instance.
func (s *Service) Kick(e *registry.Entry) { s.start(e) }

func (s *Service) start(e *registry.Entry) <-chan singleflight.Result {
	return s.flights.DoChan(e.KeyID, func() (any, error) {
		// Detached from the request: a client giving up must not abort the upstream order.
		ctx, cancel := context.WithTimeout(context.Background(), s.opts.IssueTimeout)
		defer cancel()
		return nil, s.issue(ctx, e)
	})
}

// CountRequest counts a certificate request in the metrics only: for requests that never passed the
// authentication (missing or wrong API key), which must not write to the database.
func (s *Service) CountRequest(entrypoint, result string) {
	s.metrics.Requests.WithLabelValues(entrypoint, result).Inc()
}

// LogServe records one answered (or refused) certificate request in the serving log and the metrics.
func (s *Service) LogServe(ctx context.Context, entrypoint, result string, keyID string, certID int64, remote, detail string) {
	s.CountRequest(entrypoint, result)
	err := s.store.InsertServeLog(ctx, dbq.InsertServeLogParams{
		Entrypoint:    entrypoint,
		Result:        result,
		KeyID:         store.Ptr(keyID),
		CertificateID: store.Ptr(certID),
		RemoteAddr:    store.Ptr(remote),
		Detail:        store.Ptr(detail),
	})
	if err != nil {
		s.log.Warn("serve log", "error", err)
	}
}
