// Package metrics defines the Prometheus metrics of the middleware.
package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Metrics are registered on their own registry (served on the management listener).
type Metrics struct {
	Registry *prometheus.Registry

	RemainingDays       *prometheus.GaugeVec
	NotAfter            *prometheus.GaugeVec
	LastSuccess         *prometheus.GaugeVec
	LastFailure         *prometheus.GaugeVec
	ConsecutiveFailures *prometheus.GaugeVec
	Issuances           *prometheus.CounterVec
	Requests            *prometheus.CounterVec
	InFlight            prometheus.Gauge
	RegisteredKeys      prometheus.Gauge
	ReloadFailures      prometheus.Counter
	ACMEProblems        *prometheus.CounterVec
	AccountsCreated     *prometheus.CounterVec
	AccountsBound       prometheus.Counter
	RateLimited         *prometheus.CounterVec
	RateLimit           *prometheus.GaugeVec
	NameSetCertificates *prometheus.GaugeVec
	DomainNewNameSets   *prometheus.GaugeVec
	AccountOrders       prometheus.Gauge
}

// New creates and registers all metrics.
func New() *Metrics {
	keyLabels := []string{"key", "names"}
	m := &Metrics{
		Registry: prometheus.NewRegistry(),
		RemainingDays: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "acme_middleware_certificate_remaining_days",
			Help: "Days until the current certificate of a registered key expires.",
		}, keyLabels),
		NotAfter: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "acme_middleware_certificate_not_after_timestamp_seconds",
			Help: "Expiry of the current certificate of a registered key.",
		}, keyLabels),
		LastSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "acme_middleware_issuance_last_success_timestamp_seconds",
			Help: "Time of the last successful upstream issuance per key.",
		}, keyLabels),
		LastFailure: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "acme_middleware_issuance_last_failure_timestamp_seconds",
			Help: "Time of the last failed upstream issuance per key.",
		}, keyLabels),
		ConsecutiveFailures: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "acme_middleware_issuance_consecutive_failures",
			Help: "Failed upstream issuances since the last success, per key.",
		}, keyLabels),
		Issuances: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "acme_middleware_issuances_total",
			Help: "Upstream issuance attempts by result (run by this instance).",
		}, []string{"result"}),
		Requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "acme_middleware_requests_total",
			Help: "Certificate requests by entrypoint (acme, cert) and result.",
		}, []string{"entrypoint", "result"}),
		InFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "acme_middleware_issuances_in_flight",
			Help: "Upstream issuances running or waiting for another instance, in this instance.",
		}),
		RegisteredKeys: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "acme_middleware_registered_keys",
			Help: "Number of registered CSRs.",
		}),
		ReloadFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "acme_middleware_registry_reload_failures_total",
			Help: "Failed reloads of the CSR directory (the previous registry stays active).",
		}),
		ACMEProblems: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "acme_middleware_acme_problems_total",
			Help: "ACME requests answered with a problem document, by endpoint and ACME error type " +
				"(unauthorized, externalAccountRequired, badNonce, malformed, serverInternal, ...).",
		}, []string{"endpoint", "type"}),
		AccountsCreated: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "acme_middleware_accounts_created_total",
			Help: "ACME accounts created, by whether they came with the external account binding (API key).",
		}, []string{"eab"}),
		AccountsBound: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "acme_middleware_accounts_bound_total",
			Help: "Existing ACME accounts (created without it) bound to the external account binding.",
		}),
		RateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "acme_middleware_rate_limited_total",
			Help: "Issuances refused for a rate limit, by limit: names (the middleware's name set budget, no upstream request) or upstream (the CA's rate limits).",
		}, []string{"limit"}),
		RateLimit: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "acme_middleware_rate_limit",
			Help: "Limits: names (name set budget, certificates per name set in 7 days), requests (upstream requests per second of the instance), domain (the CA's new name sets per registered domain in 7 days), account (the CA's orders per account in the window): these two not enforced, for the usage warnings. A limit not in force has no series.",
		}, []string{"limit", "window", "preset"}),
		NameSetCertificates: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "acme_middleware_name_set_certificates",
			Help: "Certificates of a name set issued in the last 7 days, all keys (upper bound of the CA's per-name-set usage: ARI renewals inside the window do not count at Let's Encrypt).",
		}, []string{"names"}),
		DomainNewNameSets: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "acme_middleware_registered_domain_new_name_sets",
			Help: "Name sets of a registered domain whose first stored certificate is from the last 7 days (usage of the CA's per-registered-domain limit, approximate).",
		}, []string{"domain"}),
		AccountOrders: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "acme_middleware_account_orders",
			Help: "Upstream orders of the account in the CA's account limit window (rate_limit{limit=\"account\"} window; letsencrypt 3h, google 1h), all kinds: an upper bound (Let's Encrypt counts new orders only; Google's quota is shared with the project's other accounts).",
		}),
	}
	m.Registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.RemainingDays, m.NotAfter, m.LastSuccess, m.LastFailure, m.ConsecutiveFailures,
		m.Issuances, m.Requests, m.InFlight, m.RegisteredKeys, m.ReloadFailures,
		m.ACMEProblems, m.AccountsCreated, m.AccountsBound,
		m.RateLimited, m.RateLimit, m.NameSetCertificates, m.DomainNewNameSets, m.AccountOrders,
	)
	// Create every known label combination at 0: a counter series that first appears with a value > 0
	// is invisible to increase()/rate(), so the first events after a start would never show.
	for _, result := range []string{"success", "failure", "rate_limited"} {
		m.Issuances.WithLabelValues(result)
	}
	for entrypoint, results := range RequestResults {
		for _, result := range results {
			m.Requests.WithLabelValues(entrypoint, result)
		}
	}
	// Problems: only serverInternal (alerted on its first occurrence); the client errors come in numbers
	// when they matter, and all endpoint x type combinations would be over a hundred series.
	for _, endpoint := range ACMEEndpoints {
		m.ACMEProblems.WithLabelValues(endpoint, "serverInternal")
	}
	for _, limit := range []string{"names", "upstream"} {
		m.RateLimited.WithLabelValues(limit)
	}
	m.AccountsCreated.WithLabelValues("true")
	m.AccountsCreated.WithLabelValues("false")
	return m
}

// RequestResults lists the result label values of acme_middleware_requests_total per entrypoint.
// "unauthorized" (missing or wrong API key) is only counted, not written to the serving log.
var RequestResults = map[string][]string{
	"acme": {"served", "refused", "issuance_failed", "rate_limited"},
	"cert": {"served", "refused", "unauthorized", "bad_request", "issuance_failed", "rate_limited", "client_gone", "error"},
}

// ACMEEndpoints are the endpoint label values of acme_middleware_acme_problems_total: the paths of the
// ACME routes (acmeserver.Register).
var ACMEEndpoints = []string{
	"/acme/directory", "/acme/new-nonce", "/acme/new-account", "/acme/account/{id}", "/acme/new-order",
	"/acme/order/{id}", "/acme/authz/{order}/{idx}", "/acme/chall/{order}/{idx}", "/acme/finalize/{id}",
	"/acme/cert/{id}", "/acme/revoke-cert", "/acme/key-change",
}
