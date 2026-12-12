package config

import (
	"strings"
	"testing"
)

func TestUpstreamEAB(t *testing.T) {
	base := func(t *testing.T) {
		t.Setenv("DATABASE_URL", "postgres://x")
		t.Setenv("CSR_DIR", "/csr")
		t.Setenv("ACME_ACCOUNT_KEY_FILE", "/key.pem")
	}
	for _, tc := range []struct {
		name, kid, hmac, err string
	}{
		{"none", "", "", ""},
		{"both", "kid-1", "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W", ""},
		{"padded", "kid-1", "c2VjcmV0", ""},
		{"kid only", "kid-1", "", "must be set together"},
		{"hmac only", "", "c2VjcmV0", "must be set together"},
		{"not base64url", "kid-1", "not/base64+", "ACME_EAB_HMAC must be base64url"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base(t)
			t.Setenv("ACME_EAB_KID", tc.kid)
			t.Setenv("ACME_EAB_HMAC", tc.hmac)
			c, err := FromEnv()
			if tc.err == "" {
				if err != nil {
					t.Fatal(err)
				}
				if c.UpstreamEABKID != tc.kid || c.UpstreamEABHMAC != tc.hmac {
					t.Fatalf("got %q %q", c.UpstreamEABKID, c.UpstreamEABHMAC)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("want %q, got %v", tc.err, err)
			}
		})
	}
}

func TestLimitNumbers(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://x")
	t.Setenv("CSR_DIR", "/csr")
	t.Setenv("ACME_ACCOUNT_KEY_FILE", "/key.pem")
	c, err := FromEnv()
	if err != nil || c.RateLimits != "letsencrypt" || c.NameSetWeeklyLimit != 0 {
		t.Fatalf("defaults: %v %+v", err, c)
	}
	t.Setenv("RATE_LIMITS", "google")
	t.Setenv("NAME_SET_WEEKLY_LIMIT", "3")
	if c, err := FromEnv(); err != nil || c.RateLimits != "google" || c.NameSetWeeklyLimit != 3 {
		t.Fatalf("google: %v %+v", err, c)
	}
	t.Setenv("NAME_SET_WEEKLY_LIMIT", "0")
	if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), "NAME_SET_WEEKLY_LIMIT must be at least 1") {
		t.Fatalf("0: %v", err)
	}
	t.Setenv("NAME_SET_WEEKLY_LIMIT", "")
	t.Setenv("ACCOUNT_ORDERS_LIMIT", "80")
	if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), "ACCOUNT_ORDERS_LIMIT is no longer supported") {
		t.Fatalf("removed variable: %v", err)
	}
}
