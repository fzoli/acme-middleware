// Package config reads the configuration from environment variables.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// LetsEncryptProduction is the default upstream directory.
const LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"

// Config is the whole service configuration. See README.md for the variables.
type Config struct {
	ListenAddr     string
	ManagementAddr string
	PublicURL      string
	DatabaseURL    string
	// DatabasePassword overrides the password of DatabaseURL (DATABASE_PASSWORD / _FILE).
	DatabasePassword string
	CSRDir           string
	CSRReload        time.Duration

	UpstreamDirectory  string
	UpstreamAccountKey string
	UpstreamEmail      string
	UpstreamProfile    string
	UpstreamCAFile     string
	// UpstreamEABKID / UpstreamEABHMAC: external account binding of the upstream CA (ACME_EAB_KID,
	// ACME_EAB_HMAC / _FILE), needed only to create the account (Google Trust Services, ZeroSSL).
	UpstreamEABKID  string
	UpstreamEABHMAC string

	// Challenge is the upstream challenge type (CHALLENGE: dns-01, dns-persist-01). dns-persist-01 writes no
	// DNS: DNS_PROVIDER is not used, the TXT records are published once by hand.
	Challenge string
	// PersistIssuerDomainName is the issuer-domain-name of the dns-persist-01 records
	// (DNS_PERSIST_ISSUER_DOMAIN_NAME, e.g. pki.goog); empty: any the CA offers.
	PersistIssuerDomainName string

	DNSProvider        string
	ChalltestsrvURL    string
	DNSResolvers       []string
	DNSSkipPropagation bool

	// Route 53 static credentials (AWS_ACCESS_KEY_ID / _FILE, AWS_SECRET_ACCESS_KEY / _FILE). Empty: AWS SDK default chain.
	AWSAccessKeyID     string
	AWSSecretAccessKey string

	APIKeyID string
	APIKey   string
	// APIKeyRequired: every new ACME account needs the EAB and every POST /cert the bearer key. false:
	// they are optional and only unlock name sets.
	APIKeyRequired bool
	// RateLimits is the preset of the defaults (RATE_LIMITS: letsencrypt, google, zerossl): the name set
	// budget and the upstream request spacing (issuer/limits.go).
	RateLimits string
	// NameSetWeeklyLimit overrides the preset's name set budget (0: the preset's).
	NameSetWeeklyLimit int
	// UpstreamRequestsPerSecond spaces the upstream HTTP requests of this instance (UPSTREAM_REQUESTS_PER_SECOND;
	// 0: the preset's, zerossl 5, others none).
	UpstreamRequestsPerSecond int
	// MaxParallelIssuances bounds the issuances of this instance that run at once (MAX_PARALLEL_ISSUANCES;
	// 0: the database pool size minus 2, at least 1). At most the pool size minus 1.
	MaxParallelIssuances int

	CheckInterval time.Duration
	IssueTimeout  time.Duration
	BackoffBase   time.Duration
	BackoffMax    time.Duration

	LogLevel string
}

// FromEnv reads and validates the configuration.
func FromEnv() (*Config, error) {
	c := &Config{
		ListenAddr:         get("LISTEN_ADDR", ":8080"),
		ManagementAddr:     get("MANAGEMENT_ADDR", ":8081"),
		PublicURL:          get("PUBLIC_URL", ""),
		DatabaseURL:        getOrFile("DATABASE_URL"),
		DatabasePassword:   getOrFile("DATABASE_PASSWORD"),
		CSRDir:             get("CSR_DIR", ""),
		UpstreamDirectory:  get("ACME_DIRECTORY_URL", LetsEncryptProduction),
		UpstreamAccountKey: get("ACME_ACCOUNT_KEY_FILE", ""),
		UpstreamEmail:      get("ACME_EMAIL", ""),
		UpstreamProfile:    get("ACME_PROFILE", ""),
		UpstreamCAFile:     get("ACME_CA_FILE", ""),
		UpstreamEABKID:     get("ACME_EAB_KID", ""),
		UpstreamEABHMAC:    getOrFile("ACME_EAB_HMAC"),
		Challenge:          get("CHALLENGE", "dns-01"),
		DNSProvider:        get("DNS_PROVIDER", "route53"),
		ChalltestsrvURL:    get("CHALLTESTSRV_URL", ""),
		APIKeyID:           get("API_KEY_ID", ""),
		APIKey:             getOrFile("API_KEY"),
		AWSAccessKeyID:     getOrFile("AWS_ACCESS_KEY_ID"),
		AWSSecretAccessKey: getOrFile("AWS_SECRET_ACCESS_KEY"),
		LogLevel:           get("LOG_LEVEL", "info"),
		DNSResolvers:       list(get("DNS_RESOLVERS", "")),
	}
	var errs []error
	c.CSRReload = dur("CSR_RELOAD_INTERVAL", time.Minute, &errs)
	c.CheckInterval = dur("CHECK_INTERVAL", time.Minute, &errs)
	c.IssueTimeout = dur("ISSUE_TIMEOUT", 10*time.Minute, &errs)
	c.BackoffBase = dur("BACKOFF_BASE", 5*time.Minute, &errs)
	c.BackoffMax = dur("BACKOFF_MAX", 6*time.Hour, &errs)
	c.DNSSkipPropagation = boolean("DNS_SKIP_PROPAGATION_CHECK", false, &errs)
	c.APIKeyRequired = boolean("API_KEY_REQUIRED", true, &errs)
	c.RateLimits = get("RATE_LIMITS", "letsencrypt")
	c.NameSetWeeklyLimit = integer("NAME_SET_WEEKLY_LIMIT", 0, &errs)
	for _, removed := range []string{"REGISTERED_DOMAIN_WEEKLY_LIMIT", "ACCOUNT_ORDERS_LIMIT"} {
		if os.Getenv(removed) != "" {
			errs = append(errs, fmt.Errorf("%s is no longer supported: the upstream CA enforces its limits itself", removed))
		}
	}
	c.UpstreamRequestsPerSecond = integer("UPSTREAM_REQUESTS_PER_SECOND", 0, &errs)
	c.MaxParallelIssuances = integer("MAX_PARALLEL_ISSUANCES", 0, &errs)

	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("DATABASE_URL is required"))
	}
	if c.CSRDir == "" {
		errs = append(errs, errors.New("CSR_DIR is required"))
	}
	if c.UpstreamAccountKey == "" {
		errs = append(errs, errors.New("ACME_ACCOUNT_KEY_FILE is required"))
	}
	c.PersistIssuerDomainName = strings.ToLower(strings.TrimSuffix(get("DNS_PERSIST_ISSUER_DOMAIN_NAME", ""), "."))
	provider := c.DNSProvider
	switch c.Challenge {
	case "dns-01":
	case "dns-persist-01":
		provider = "" // no DNS writes
	default:
		errs = append(errs, fmt.Errorf("unknown CHALLENGE %q (dns-01, dns-persist-01)", c.Challenge))
	}
	if c.PersistIssuerDomainName != "" && c.Challenge != "dns-persist-01" {
		errs = append(errs, errors.New("DNS_PERSIST_ISSUER_DOMAIN_NAME needs CHALLENGE=dns-persist-01"))
	}
	switch provider {
	case "":
	case "route53":
	case "acmedns":
		// Read by lego itself: https://go-acme.github.io/lego/dns/acme-dns/
		if os.Getenv("ACME_DNS_API_BASE") == "" {
			errs = append(errs, errors.New("ACME_DNS_API_BASE is required for DNS_PROVIDER=acmedns"))
		}
		if os.Getenv("ACME_DNS_STORAGE_PATH") == "" && os.Getenv("ACME_DNS_STORAGE_BASE_URL") == "" {
			errs = append(errs, errors.New("ACME_DNS_STORAGE_PATH or ACME_DNS_STORAGE_BASE_URL is required for DNS_PROVIDER=acmedns"))
		}
	case "challtestsrv":
		if c.ChalltestsrvURL == "" {
			errs = append(errs, errors.New("CHALLTESTSRV_URL is required for DNS_PROVIDER=challtestsrv"))
		}
	default:
		errs = append(errs, fmt.Errorf("unknown DNS_PROVIDER %q (route53, acmedns, challtestsrv)", c.DNSProvider))
	}
	if (c.APIKeyID == "") != (c.APIKey == "") {
		errs = append(errs, errors.New("API_KEY_ID and API_KEY must be set together"))
	}
	if (c.UpstreamEABKID == "") != (c.UpstreamEABHMAC == "") {
		errs = append(errs, errors.New("ACME_EAB_KID and ACME_EAB_HMAC must be set together"))
	} else if c.UpstreamEABHMAC != "" {
		if _, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(c.UpstreamEABHMAC, "=")); err != nil {
			errs = append(errs, fmt.Errorf("ACME_EAB_HMAC must be base64url: %w", err))
		}
	}
	for _, l := range []struct {
		name string
		v    int
	}{{"NAME_SET_WEEKLY_LIMIT", c.NameSetWeeklyLimit}, {"UPSTREAM_REQUESTS_PER_SECOND", c.UpstreamRequestsPerSecond}, {"MAX_PARALLEL_ISSUANCES", c.MaxParallelIssuances}} {
		if os.Getenv(l.name) != "" && l.v < 1 {
			errs = append(errs, fmt.Errorf("%s must be at least 1", l.name))
		}
	}
	if c.APIKey != "" {
		if _, err := c.APIKeyBytes(); err != nil {
			errs = append(errs, fmt.Errorf("API_KEY must be base64url: %w", err))
		}
	}
	return c, errors.Join(errs...)
}

// APIKeyBytes is the HMAC key of the external account binding (API_KEY is base64url, as in ACME EAB).
func (c *Config) APIKeyBytes() ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(c.APIKey, "="))
}

func get(name, def string) string {
	if v, ok := os.LookupEnv(name); ok && v != "" {
		return v
	}
	return def
}

// getOrFile reads NAME, or the file named by NAME_FILE (Docker secrets).
func getOrFile(name string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	if f := os.Getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

func list(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func dur(name string, def time.Duration, errs *[]error) time.Duration {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %w", name, err))
		return def
	}
	return d
}

func integer(name string, def int, errs *[]error) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %w", name, err))
		return def
	}
	return n
}

func boolean(name string, def bool, errs *[]error) bool {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: %w", name, err))
		return def
	}
	return b
}
