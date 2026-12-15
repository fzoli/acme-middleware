// Renewal times and the proactive loop: missing certificates, renewals, ARI windows, metrics, cleanup.

package issuer

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/fzoli/acme-middleware/internal/dbq"
	"github.com/fzoli/acme-middleware/internal/pemutil"
	"github.com/fzoli/acme-middleware/internal/registry"
	"github.com/fzoli/acme-middleware/internal/store"
	"github.com/fzoli/acme-middleware/internal/upstream"
)

// Proactive renewal happens at a point of the lifetime in [renewFrom, renewFrom+renewSpread), chosen by
// the serial: certificates issued together renew days apart (90 days: day 40.5 to 49.5), and as every
// renewal draws again, they drift further apart. On average still at half of the lifetime.
const (
	renewFrom   = 0.45
	renewSpread = 0.10
)

// renewAt is the regular renewal time of a certificate. Migration 00004 computes the same in SQL for the
// certificates stored before it.
func renewAt(serial string, notBefore, notAfter time.Time) time.Time {
	h := sha256.Sum256([]byte(serial))
	f := renewFrom + renewSpread*float64(binary.BigEndian.Uint32(h[:4]))/(1<<32)
	return notBefore.Add(time.Duration(f * float64(notAfter.Sub(notBefore))))
}

// RenewAt is when a certificate stops being "current": its stored renewal time (renewAt), or the start
// of the CA's ARI window if that comes first.
func RenewAt(c *dbq.Certificate) time.Time {
	t := c.RenewAt.Time
	if c.AriWindowStart.Valid && c.AriWindowStart.Time.Before(t) {
		t = c.AriWindowStart.Time
	}
	return t
}

func (s *Service) needsRenewal(c *dbq.Certificate) bool { return !s.now().Before(RenewAt(c)) }

// Client ARI (RFC 9773, the middleware's renewalInfo endpoint).
const (
	// clientRenewMargin puts a registered key's window after the middleware's own renewal of it: a
	// client asking inside the window gets the new certificate from the cache.
	clientRenewMargin = time.Hour
	// ClientARIRetry is the Retry-After of the renewalInfo answers.
	ClientARIRetry = 6 * time.Hour
)

// ErrUnknownCertificate: the certificate is not one the middleware issued (or it was deleted).
var ErrUnknownCertificate = errors.New("unknown certificate")

// RenewalWindow is a suggested renewal window for a client (RFC 9773 section 4.2).
type RenewalWindow struct {
	Start, End     time.Time
	ExplanationURL string
}

// ClientRenewalWindow is the renewal window the middleware suggests to its clients for one of its
// certificates (certID as in RFC 9773 section 4.1):
//   - registered key: from an hour after the middleware's own renewal time (the stored spread renewal
//     time, or the start of the CA's ARI window if that is earlier): by then the new certificate is in
//     the cache, so the client gets it instead of the old one;
//   - name set key: from its renewal time (a request after it waits for a new certificate);
//   - revoked, expired, or no longer the key's current certificate: a window in the past (renew now).
//
// The window ends 5 % of the lifetime later (at least an hour).
func (s *Service) ClientRenewalWindow(ctx context.Context, certID string) (RenewalWindow, error) {
	serial, err := upstream.SerialFromARICertID(certID)
	if err != nil {
		return RenewalWindow{}, ErrUnknownCertificate
	}
	c, err := s.store.GetCertificateBySerial(ctx, serial)
	if store.IsNotFound(err) || (err == nil && c.AriCertID != certID) {
		return RenewalWindow{}, ErrUnknownCertificate
	}
	if err != nil {
		return RenewalWindow{}, err
	}
	now := s.now()
	renewNow := RenewalWindow{Start: now.Add(-2 * time.Hour), End: now.Add(-time.Hour)}
	if c.RevokedAt.Valid || !now.Before(c.NotAfter.Time) {
		return renewNow, nil
	}
	cur, err := s.store.CurrentCertificate(ctx, c.KeyID)
	if err != nil && !store.IsNotFound(err) {
		return RenewalWindow{}, err
	}
	if err == nil && cur.ID != c.ID {
		return renewNow, nil // replaced: the new one is in the cache
	}
	start := RenewAt(&c)
	if !c.Dynamic {
		start = start.Add(clientRenewMargin)
	}
	w := RenewalWindow{Start: start, End: start.Add(max(c.NotAfter.Time.Sub(c.NotBefore.Time)/20, time.Hour))}
	if c.AriExplanationUrl != nil && c.AriWindowStart.Valid && !c.AriWindowStart.Time.After(c.RenewAt.Time) {
		w.ExplanationURL = *c.AriExplanationUrl // the CA's window moved the renewal
	}
	return w, nil
}

// Run is the proactive loop: issue missing certificates, renew at the renewal time, poll ARI, export
// metrics and clean up. It runs in every instance; the advisory locks of the DNS-01 records keep
// the issuance of the same names single.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(s.opts.CheckInterval)
	defer t.Stop()
	lastCleanup := time.Time{}
	for {
		s.Tick(ctx)
		if s.now().Sub(lastCleanup) > time.Hour {
			s.cleanup(ctx)
			lastCleanup = s.now()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick runs one round of the proactive loop.
func (s *Service) Tick(ctx context.Context) {
	reg := s.reg.Get()
	s.metrics.RegisteredKeys.Set(float64(len(reg.Entries())))
	s.usageMetrics(ctx)
	if s.up.SupportsARI() {
		s.checkARI(ctx, reg)
	}
	for _, e := range reg.Entries() {
		labels := []string{e.ShortKeyID(), e.SANKey()}
		c, err := s.store.CurrentCertificate(ctx, e.KeyID)
		switch {
		case err == nil:
			s.metrics.RemainingDays.WithLabelValues(labels...).Set(c.NotAfter.Time.Sub(s.now()).Hours() / 24)
			s.metrics.NotAfter.WithLabelValues(labels...).Set(float64(c.NotAfter.Time.Unix()))
			if s.needsRenewal(&c) {
				s.Kick(e)
			}
		case store.IsNotFound(err):
			s.metrics.RemainingDays.WithLabelValues(labels...).Set(0)
			s.metrics.NotAfter.WithLabelValues(labels...).Set(0)
			s.Kick(e)
		default:
			s.log.Error("reading current certificate", "key", e.ShortKeyID(), "error", err)
			continue
		}
		if st, err := s.store.GetIssuanceState(ctx, e.KeyID); err == nil {
			if st.LastSuccessAt.Valid {
				s.metrics.LastSuccess.WithLabelValues(labels...).Set(float64(st.LastSuccessAt.Time.Unix()))
			}
			if st.LastErrorAt.Valid {
				s.metrics.LastFailure.WithLabelValues(labels...).Set(float64(st.LastErrorAt.Time.Unix()))
			}
			s.metrics.ConsecutiveFailures.WithLabelValues(labels...).Set(float64(st.ConsecutiveFailures))
		}
	}
}

func (s *Service) checkARI(ctx context.Context, reg *registry.Registry) {
	certs, err := s.store.ListCurrentCertificates(ctx)
	if err != nil {
		s.log.Error("listing certificates for ARI", "error", err)
		return
	}
	for _, c := range certs {
		if _, ok := reg.ByKeyID(c.KeyID); !ok || s.now().Before(c.AriNextCheck.Time) {
			continue
		}
		leaf, err := pemutil.Leaf([]byte(c.ChainPem))
		if err != nil {
			continue
		}
		info, err := s.up.GetRenewalInfo(ctx, leaf)
		if err != nil {
			if !errors.Is(err, upstream.ErrNoARI) {
				s.log.Warn("ARI query failed", "serial", c.Serial, "error", err)
			}
			_ = s.store.PostponeCertificateARI(ctx, dbq.PostponeCertificateARIParams{ID: c.ID, AriNextCheck: store.TS(s.now().Add(time.Hour))})
			continue
		}
		retry := info.RetryAfter
		if retry <= 0 {
			retry = s.opts.ARIDefaultRetry
		}
		retry = min(max(retry, time.Hour), 24*time.Hour)
		if !c.AriWindowStart.Valid || !c.AriWindowStart.Time.Equal(info.Start) {
			s.log.Info("ARI window", "serial", c.Serial, "start", info.Start, "end", info.End, "explanation", info.ExplanationURL)
		}
		err = s.store.UpdateCertificateARI(ctx, dbq.UpdateCertificateARIParams{
			ID:                c.ID,
			AriWindowStart:    store.TS(info.Start),
			AriWindowEnd:      store.TS(info.End),
			AriExplanationUrl: store.Ptr(info.ExplanationURL),
			AriNextCheck:      store.TS(s.now().Add(retry)),
		})
		if err != nil {
			s.log.Error("storing ARI window", "error", err)
		}
	}
}

func (s *Service) cleanup(ctx context.Context) {
	now := s.now()
	if _, err := s.store.DeleteExpiredNonces(ctx); err != nil {
		s.log.Warn("cleanup nonces", "error", err)
	}
	if _, err := s.store.DeleteExpiredOrders(ctx, store.TS(now.Add(-24*time.Hour))); err != nil {
		s.log.Warn("cleanup orders", "error", err)
	}
	if _, err := s.store.DeleteExpiredCertificates(ctx, store.TS(now.Add(-s.opts.CertRetention))); err != nil {
		s.log.Warn("cleanup certificates", "error", err)
	}
	if _, err := s.store.DeleteOldServeLog(ctx, store.TS(now.Add(-s.opts.ServeLogRetention))); err != nil {
		s.log.Warn("cleanup serve log", "error", err)
	}
	if _, err := s.store.DeleteOldUpstreamOrders(ctx, store.TS(now.Add(-s.opts.OrderRetention))); err != nil {
		s.log.Warn("cleanup upstream orders", "error", err)
	}
}

// usageMetrics exports the usage of the CA's limits, for the warnings (nothing is refused by them):
// certificates per name set and new name sets per registered domain in the last 7 days (from the stored
// certificates), and the account's orders in the account limit's window (from the order log). Upper
// bounds at Let's Encrypt: it does not count ARI renewals inside the window (nor renewals for the account
// limit); certificates and orders outside the middleware are not seen.
func (s *Service) usageMetrics(ctx context.Context) {
	since := store.TS(s.now().Add(-nameSetWindow))
	counts, err := s.store.NameSetCertificateCounts(ctx, since)
	if err != nil {
		s.log.Error("counting name set certificates", "error", err)
		return
	}
	s.metrics.NameSetCertificates.Reset()
	for _, c := range counts {
		s.metrics.NameSetCertificates.WithLabelValues(c.Names).Set(float64(c.Certificates))
	}
	newSets, err := s.store.NewNameSets(ctx, since)
	if err != nil {
		s.log.Error("counting new name sets", "error", err)
		return
	}
	perDomain := map[string]int{}
	for _, names := range newSets {
		for _, d := range RegisteredDomains(strings.Split(names, ",")) {
			perDomain[d]++
		}
	}
	s.metrics.DomainNewNameSets.Reset()
	for d, n := range perDomain {
		s.metrics.DomainNewNameSets.WithLabelValues(d).Set(float64(n))
	}
	if w := s.opts.Limits.AccountWindow; w > 0 {
		n, err := s.store.CountUpstreamOrders(ctx, store.TS(s.now().Add(-w)))
		if err != nil {
			s.log.Error("counting upstream orders", "error", err)
			return
		}
		s.metrics.AccountOrders.Set(float64(n))
	}
}
