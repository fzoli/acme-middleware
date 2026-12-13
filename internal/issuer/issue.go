// One issuance: an issuance slot, the advisory locks of the DNS-01 records, the upstream order (or the
// resumed one), storing the chain; failures and rate limit refusals with their backoff.

package issuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fzoli/acme-middleware/internal/dbq"
	"github.com/fzoli/acme-middleware/internal/pemutil"
	"github.com/fzoli/acme-middleware/internal/registry"
	"github.com/fzoli/acme-middleware/internal/store"
	"github.com/fzoli/acme-middleware/internal/upstream"
)

func (s *Service) issue(ctx context.Context, e *registry.Entry) error {
	s.metrics.InFlight.Inc()
	defer s.metrics.InFlight.Dec()
	for waited := false; ; waited = true {
		done, err := s.issueLocked(ctx, e)
		if done {
			return err
		}
		if !waited {
			s.log.Info("waiting for a running issuance of the same names", "key", e.ShortKeyID(), "names", e.SANKey())
		}
		// Another issuance holds a lock of the names: wait until it finishes, then re-check.
		t := time.NewTimer(s.opts.LockPoll)
		select {
		case <-ctx.Done():
			t.Stop()
			return fmt.Errorf("waiting for the issuance in another instance: %w", ctx.Err())
		case <-t.C:
		}
	}
}

// lockKeys are the Postgres advisory lock keys of an issuance: one per DNS-01 record name
// (_acme-challenge.<name without "*.">), sorted. Two issuances that write the same TXT record (other keys
// of the same names, a name set next to a registered key, overlapping name sets) never run at the same
// time: some DNS providers (acme-dns) keep only the most recent values of a record.
func lockKeys(sans []string) []int64 {
	var records []string
	for _, n := range sans {
		records = append(records, "_acme-challenge."+strings.TrimPrefix(n, "*."))
	}
	sort.Strings(records)
	records = slices.Compact(records)
	keys := make([]int64, len(records))
	for i, r := range records {
		sum := sha256.Sum256([]byte("acme-middleware:dns01:" + r))
		keys[i] = int64(binary.BigEndian.Uint64(sum[:8]))
	}
	return keys
}

// issueLocked runs one issuance under the transaction-scoped advisory locks of its DNS-01 records.
// done=false means a lock is held by another issuance (this or another instance). The locks are
// released with the transaction, also when the instance dies. It takes an issuance slot first (the
// transaction holds a database connection), and gives it back while waiting for a lock.
func (s *Service) issueLocked(ctx context.Context, e *registry.Entry) (done bool, err error) {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return true, fmt.Errorf("waiting for a free issuance slot: %w", ctx.Err())
	}
	defer func() { <-s.slots }()

	tx, err := s.store.Pool.Begin(ctx)
	if err != nil {
		return true, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := s.store.WithTx(tx)

	// Try-locks only (no waiting inside the transaction): no deadlock between overlapping name sets.
	for _, k := range lockKeys(e.SANs) {
		locked, err := q.TryAdvisoryXactLock(ctx, k)
		if err != nil {
			return true, err
		}
		if !locked {
			return false, nil
		}
	}

	cur, err := q.CurrentCertificate(ctx, e.KeyID)
	hasCur := err == nil
	if err != nil && !store.IsNotFound(err) {
		return true, err
	}
	if hasCur && !s.needsRenewal(&cur) {
		return true, nil // done meanwhile (other instance or earlier flight)
	}

	st, err := q.GetIssuanceState(ctx, e.KeyID)
	if err != nil && !store.IsNotFound(err) {
		return true, err
	}
	if err == nil && st.BackoffUntil.Valid && s.now().Before(st.BackoffUntil.Time) {
		msg := "previous attempt failed"
		if st.LastError != nil {
			msg = *st.LastError
		}
		return true, storedIssueError(msg, st.BackoffUntil.Time)
	}

	log := s.log.With("key", e.ShortKeyID(), "names", e.SANKey())
	if r, err := s.checkBudget(ctx, q, e); err != nil {
		return true, err
	} else if r != nil {
		return true, s.recordRateLimited(e, log, r)
	}
	replaces := s.replacesFor(hasCur, &cur)
	resume := ""
	if st.OrderUrl != nil {
		resume = *st.OrderUrl
	}
	for {
		started := s.now()
		chain, echoed, err := s.request(ctx, e, replaces, resume, log)
		if err == nil {
			return true, s.finish(ctx, tx, q, e, chain, echoed, started, log)
		}
		if retry, ok := upstream.RateLimited(err); ok {
			// Refused by the CA's rate limits: wait as long as it asks, not a failure.
			return true, s.recordRateLimited(e, log, &refusal{limit: limitUpstream, msg: upstream.ProblemDetail(err), retry: s.upstreamRetry(retry)})
		}
		if replaces == "" || !upstream.ReplacesRejected(err) {
			// Failure: record it outside the (rolled back) transaction and back off.
			s.metrics.Issuances.WithLabelValues("failure").Inc()
			return true, s.recordFailure(e, log, upstream.ProblemDetail(err))
		}
		// The CA does not take "replaces" for this order: open it again without it.
		log.Warn("upstream refused replaces, ordering without it", "replaces", replaces, "error", upstream.ProblemDetail(err))
		replaces, resume = "", ""
	}
}

// upstreamRetry is when to try again after the CA's rate limit refusal: its Retry-After (an hour without
// one), between minLimitRetry and upstreamMaxRetry.
func (s *Service) upstreamRetry(retryAfter time.Duration) time.Time {
	return s.now().Add(upstreamWait(retryAfter))
}

func upstreamWait(retryAfter time.Duration) time.Duration {
	if retryAfter <= 0 {
		retryAfter = upstreamDefaultRetry
	}
	return min(max(retryAfter, minLimitRetry), upstreamMaxRetry)
}

// request runs the upstream order. echoed is the "replaces" of the order the CA opened (empty when not
// echoed, dropped after "alreadyReplaced", or a stored order was resumed).
func (s *Service) request(ctx context.Context, e *registry.Entry, replaces, resume string, log *slog.Logger) (chain []byte, echoed string, err error) {
	req := upstream.Request{
		CSR:            e.CSR,
		ResumeOrderURL: resume,
		ReplacesCertID: replaces,
		OnOrder: func(orderURL, opened string) error {
			if resume != "" {
				// Expired, invalid, or finalized for another key (the CA's order reuse handed it to another
				// key of the same names).
				log.Warn("stored upstream order not usable, opened a new one", "stored", resume, "order", orderURL)
			}
			echoed = opened
			// Outside the transaction: must survive a crash of this instance.
			if err := s.store.SetIssuanceOrder(ctx, dbq.SetIssuanceOrderParams{KeyID: e.KeyID, OrderUrl: &orderURL}); err != nil {
				return err
			}
			return s.recordOrder(ctx, e, orderURL, opened)
		},
	}
	log.Info("requesting certificate upstream", "resume", resume != "", "replaces", replaces)
	chain, err = s.up.Issue(ctx, req)
	return chain, echoed, err
}

// Order kinds in the audit log (upstream_orders.kind): what the order was, not how the CA counted it.
const (
	// orderNew: the name set had no certificate before.
	orderNew = "new"
	// orderRenewal: the name set had a certificate, the order replaces none.
	orderRenewal = "renewal"
	// orderReplaces: the CA took (echoed) "replaces"; Let's Encrypt exempts it from its limits only inside
	// the replaced certificate's ARI window.
	orderReplaces = "ari"
)

// recordOrder writes an opened upstream order to the audit log (upstream_orders, kept OrderRetention).
func (s *Service) recordOrder(ctx context.Context, e *registry.Entry, orderURL, replaces string) error {
	names := e.SANKey()
	kind := orderReplaces
	if replaces == "" {
		issued, err := s.store.NameSetIssuedBefore(ctx, &names)
		if err != nil {
			return err
		}
		kind = orderNew
		if issued {
			kind = orderRenewal
		}
	}
	return s.store.InsertUpstreamOrder(ctx, dbq.InsertUpstreamOrderParams{
		OrderUrl: orderURL, KeyID: e.KeyID, Names: names, Domains: RegisteredDomains(e.SANs),
		Kind: kind, Replaces: store.Ptr(replaces),
	})
}

// finish stores an issued chain and commits.
func (s *Service) finish(ctx context.Context, tx pgx.Tx, q *dbq.Queries, e *registry.Entry, chain []byte, replaces string, started time.Time, log *slog.Logger) error {
	c, err := s.storeChain(ctx, q, e, chain, replaces)
	if err == nil {
		if err = q.RecordIssuanceSuccess(ctx, e.KeyID); err == nil {
			err = tx.Commit(ctx)
		}
	}
	if err != nil {
		s.metrics.Issuances.WithLabelValues("failure").Inc()
		return s.recordFailure(e, log, err.Error())
	}
	s.metrics.Issuances.WithLabelValues("success").Inc()
	log.Info("certificate issued", "serial", c.Serial, "not_after", c.NotAfter.Time, "replaces", replaces, "took", s.now().Sub(started))
	return nil
}

// recordFailure stores a failed attempt outside the issuance transaction and starts the backoff.
func (s *Service) recordFailure(e *registry.Entry, log *slog.Logger, msg string) *IssueError {
	fctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n, rerr := s.store.RecordIssuanceFailure(fctx, dbq.RecordIssuanceFailureParams{KeyID: e.KeyID, LastError: &msg, KeepOrder: true})
	if rerr == nil {
		until := s.now().Add(s.backoff(int(n)))
		rerr = s.store.SetIssuanceBackoff(fctx, dbq.SetIssuanceBackoffParams{KeyID: e.KeyID, BackoffUntil: store.TS(until)})
		log.Error("certificate issuance failed", "error", msg, "failures", n, "retry_after", until)
	}
	if rerr != nil {
		log.Error("recording issuance failure", "error", rerr)
	}
	return storedIssueError(msg, time.Time{})
}

// recordRateLimited stores a refusal by the name set budget or the CA's rate limits: not a failure
// (consecutive failures unchanged, no backoff doubling), the next attempt waits until r.retry.
func (s *Service) recordRateLimited(e *registry.Entry, log *slog.Logger, r *refusal) *IssueError {
	s.metrics.Issuances.WithLabelValues("rate_limited").Inc()
	s.metrics.RateLimited.WithLabelValues(r.limit).Inc()
	msg := r.message()
	log.Warn("issuance rate limited", "limit", r.limit, "detail", r.msg, "retry_after", r.retry)
	fctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.store.RecordRateLimited(fctx, dbq.RecordRateLimitedParams{KeyID: e.KeyID, LastError: &msg, BackoffUntil: store.TS(r.retry)}); err != nil {
		log.Error("recording rate limit refusal", "error", err)
	}
	ie := storedIssueError(msg, time.Time{})
	ie.RetryAt = r.retry
	return ie
}

func (s *Service) backoff(failures int) time.Duration {
	d := s.opts.BackoffBase
	for i := 1; i < failures && d < s.opts.BackoffMax; i++ {
		d *= 2
	}
	return min(d, s.opts.BackoffMax)
}

// storeChain validates an issued chain against the registered CSR and stores it as the current certificate.
func (s *Service) storeChain(ctx context.Context, q *dbq.Queries, e *registry.Entry, chain []byte, replaces string) (dbq.Certificate, error) {
	leaf, err := pemutil.Leaf(chain)
	if err != nil {
		return dbq.Certificate{}, fmt.Errorf("issued chain: %w", err)
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, e.CSR.RawSubjectPublicKeyInfo) {
		return dbq.Certificate{}, errors.New("issued certificate has a different public key than the CSR")
	}
	if !slices.Equal(registry.NormalizeNames(leaf.DNSNames), e.SANs) {
		return dbq.Certificate{}, fmt.Errorf("issued certificate names %v differ from the CSR %v", leaf.DNSNames, e.SANs)
	}
	ariID, err := upstream.ARICertID(leaf)
	if err != nil {
		return dbq.Certificate{}, err
	}
	serial := leaf.SerialNumber.Text(16)
	return q.InsertCertificate(ctx, dbq.InsertCertificateParams{
		Names:        store.Ptr(e.SANKey()),
		KeyID:        e.KeyID,
		Serial:       serial,
		AriCertID:    ariID,
		ChainPem:     string(chain),
		NotBefore:    store.TS(leaf.NotBefore),
		NotAfter:     store.TS(leaf.NotAfter),
		RenewAt:      store.TS(renewAt(serial, leaf.NotBefore, leaf.NotAfter)),
		AriNextCheck: store.TS(s.now()),
		Replaces:     store.Ptr(replaces),
		Dynamic:      e.Dynamic,
	})
}
