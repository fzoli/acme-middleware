package app

import (
	"strings"
	"testing"

	"github.com/fzoli/acme-middleware/internal/config"
)

func TestRateLimits(t *testing.T) {
	for _, c := range []struct {
		name      string
		cfg       config.Config
		want, err string
	}{
		{"unset", config.Config{}, "names=5/7d", ""},
		{"letsencrypt", config.Config{RateLimits: "letsencrypt", NameSetWeeklyLimit: 4}, "names=4/7d", ""},
		{"google", config.Config{RateLimits: "google"}, "none", ""},
		{"google with a budget", config.Config{RateLimits: "google", NameSetWeeklyLimit: 5}, "names=5/7d", ""},
		{"zerossl", config.Config{RateLimits: "zerossl"}, "requests=5/s", ""},
		{"zerossl slower", config.Config{RateLimits: "zerossl", UpstreamRequestsPerSecond: 3}, "requests=3/s", ""},
		{"letsencrypt paced", config.Config{RateLimits: "letsencrypt", UpstreamRequestsPerSecond: 10}, "names=5/7d requests=10/s", ""},
		{"unknown", config.Config{RateLimits: "buypass"}, "", "RATE_LIMITS: unknown rate limit preset"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := RateLimits(&c.cfg)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("want %q, got %v", c.err, err)
				}
				return
			}
			if err != nil || got.String() != c.want {
				t.Fatalf("%v: %s", err, got.String())
			}
		})
	}
}
