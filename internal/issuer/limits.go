package issuer

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Rate limits. The upstream CA enforces its own limits: the middleware does not copy them. When the CA
// refuses an order ("rateLimited", or HTTP 429), the issuance waits for the CA's Retry-After, without
// counting as a failure (no backoff doubling, no failure alert): a refused request costs nothing at the
// CA.
//
// The middleware keeps one limit of its own, the name set budget: keys of a name set (clients with their
// own keys) get certificates only while the certificates of the same names issued in the last 7 days stay
// below NameSetWeekly minus the number of registered keys with these names. The CA cannot tell a
// registered key's renewal from a name set client's new key; the budget keeps room for the registered
// keys, so name set clients cannot use up the CA's per-name-set limit (Let's Encrypt: 5 certificates of
// an identical name set a week) before them.

// Presets of the defaults (RATE_LIMITS).
const (
	PresetLetsEncrypt = "letsencrypt"
	PresetGoogle      = "google"
	PresetZeroSSL     = "zerossl"
)

// nameSetWindow is the window of the name set budget (Let's Encrypt's per-name-set limit).
const nameSetWindow = 7 * 24 * time.Hour

// RateLimits are the middleware's limits.
type RateLimits struct {
	Preset string
	// NameSetWeekly is the name set budget: certificates of one name set in 7 days, registered keys
	// included (0: no budget).
	NameSetWeekly int
	// RequestsPerSecond spaces the upstream HTTP requests of this instance (0: no spacing).
	RequestsPerSecond int
	// DomainWeekly is the CA's limit of new name sets per registered domain in 7 days (0: none). Not
	// enforced: only exported, for the usage warning.
	DomainWeekly int
	// AccountOrders per AccountWindow is the CA's limit of orders of one account (Google: of the Cloud
	// project, all its accounts). Not enforced: only exported, for the usage warning.
	AccountOrders int
	AccountWindow time.Duration
}

// PresetLimits returns the defaults of a preset: letsencrypt has a per-name-set limit of 5 a week, so its
// name set budget is 5; google and zerossl have no such limit (no budget); zerossl allows 7 requests a
// second (5 kept).
func PresetLimits(preset string) (RateLimits, error) {
	switch preset {
	case PresetLetsEncrypt:
		return RateLimits{Preset: preset, NameSetWeekly: 5, DomainWeekly: 50, AccountOrders: 300, AccountWindow: 3 * time.Hour}, nil
	case PresetGoogle:
		return RateLimits{Preset: preset, AccountOrders: 100, AccountWindow: time.Hour}, nil
	case PresetZeroSSL:
		return RateLimits{Preset: preset, RequestsPerSecond: 5}, nil
	}
	return RateLimits{}, fmt.Errorf("unknown rate limit preset %q (%s, %s, %s)", preset, PresetLetsEncrypt, PresetGoogle, PresetZeroSSL)
}

// Override sets the numbers (0: keep the preset's).
func (r *RateLimits) Override(nameSetWeekly, requestsPerSecond int) {
	if nameSetWeekly > 0 {
		r.NameSetWeekly = nameSetWeekly
	}
	if requestsPerSecond > 0 {
		r.RequestsPerSecond = requestsPerSecond
	}
}

// String lists the limits for the startup log: "names=5/7d requests=5/s".
func (r RateLimits) String() string {
	var parts []string
	if r.NameSetWeekly > 0 {
		parts = append(parts, fmt.Sprintf("names=%d/7d", r.NameSetWeekly))
	}
	if r.RequestsPerSecond > 0 {
		parts = append(parts, fmt.Sprintf("requests=%d/s", r.RequestsPerSecond))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, " ")
}

// minLimitRetry is the shortest wait after a refusal (the budget's or the CA's).
const minLimitRetry = 5 * time.Minute

// upstreamDefaultRetry is the wait after a refusal by the CA without Retry-After.
const upstreamDefaultRetry = time.Hour

// upstreamMaxRetry caps the CA's Retry-After: a longer (or misread) one is not waited out in one go; a
// refused request costs nothing at the CA, so asking again a day later is harmless.
const upstreamMaxRetry = 24 * time.Hour

// slotFree decides a sliding window limit: times are the counted events inside the window, oldest first,
// allowed the number of events the window may hold. ok means there is room; otherwise at is when the
// window drops below allowed (zero when it never will: allowed <= 0).
func slotFree(times []time.Time, allowed int, window time.Duration) (at time.Time, ok bool) {
	if len(times) < allowed {
		return time.Time{}, true
	}
	if allowed <= 0 {
		return time.Time{}, false
	}
	return times[len(times)-allowed].Add(window), false
}

// retryAt is when to try again after a refusal: when the slot frees up, but not before minLimitRetry;
// with no slot ever (zero), after a window, to pick up a changed configuration.
func retryAt(now, free time.Time, window time.Duration) time.Time {
	if free.IsZero() {
		return now.Add(window)
	}
	return later(free, now.Add(minLimitRetry))
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// RegisteredDomains are the registered domains (eTLD+1 by the Public Suffix List) of a name set, sorted
// and unique: *.c1.example.com and dev.example.com are both example.com.
func RegisteredDomains(sans []string) []string {
	var out []string
	for _, n := range sans {
		host := strings.TrimPrefix(n, "*.")
		d, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil {
			d = host // a public suffix itself: the CA refuses it anyway
		}
		out = append(out, d)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Refusal sources (label of acme_middleware_rate_limited_total).
const (
	// limitNames: the middleware's name set budget.
	limitNames = "names"
	// limitUpstream: the upstream CA's rate limit.
	limitUpstream = "upstream"
)

// refusal is a refusal by the name set budget or by the CA.
type refusal struct {
	limit string
	msg   string
	retry time.Time
}

func (r *refusal) message() string {
	prefix := rateLimitedByBudget
	if r.limit == limitUpstream {
		prefix = rateLimitedByCA
	}
	return fmt.Sprintf("%s%s (next attempt after %s)", prefix, r.msg, r.retry.UTC().Format(time.RFC3339))
}
