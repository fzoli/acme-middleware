package issuer

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPresets(t *testing.T) {
	for preset, want := range map[string]string{
		PresetLetsEncrypt: "names=5/7d",
		PresetGoogle:      "none",
		PresetZeroSSL:     "requests=5/s",
	} {
		l, err := PresetLimits(preset)
		if err != nil || l.String() != want {
			t.Errorf("%s: %v %s, want %s", preset, err, l.String(), want)
		}
	}
	g, _ := PresetLimits(PresetGoogle)
	g.Override(3, 2)
	if got := g.String(); got != "names=3/7d requests=2/s" {
		t.Errorf("override: %s", got)
	}
	le, _ := PresetLimits(PresetLetsEncrypt)
	le.Override(0, 0)
	if le.NameSetWeekly != 5 {
		t.Error("0 keeps the preset's number")
	}
	if _, err := PresetLimits("buypass"); err == nil {
		t.Error("unknown preset accepted")
	}
}

func TestRefusalMessage(t *testing.T) {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	for _, r := range []refusal{{limit: limitNames, msg: "x", retry: at}, {limit: limitUpstream, msg: "y", retry: at}} {
		ie := storedIssueError(r.message(), at)
		if !ie.RateLimited || !ie.RetryAt.Equal(at) || !strings.Contains(ie.Msg, "next attempt after 2026-12-08T10:00:00Z") {
			t.Errorf("%s: %+v", r.limit, ie)
		}
	}
	if ie := storedIssueError("rate limited by the middleware: 5 certificates", at); !ie.RateLimited {
		t.Error("a refusal stored by an earlier version is still a rate limit refusal")
	}
	if ie := storedIssueError("acme: error: 400 :: badCSR", at); ie.RateLimited || !ie.RetryAt.IsZero() {
		t.Error("a failure is not a rate limit refusal")
	}
}

func TestSlotFree(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	week := 7 * 24 * time.Hour
	times := []time.Time{t0, t0.Add(time.Hour), t0.Add(2 * time.Hour)}
	if _, ok := slotFree(times, 4, week); !ok {
		t.Fatal("3 of 4: room")
	}
	at, ok := slotFree(times, 3, week)
	if ok || !at.Equal(t0.Add(week)) {
		t.Fatalf("3 of 3: free when the oldest leaves the window: %v %v", at, ok)
	}
	at, ok = slotFree(times, 2, week)
	if ok || !at.Equal(t0.Add(time.Hour).Add(week)) {
		t.Fatalf("3 of 2: free when the two oldest left: %v %v", at, ok)
	}
	if at, ok = slotFree(nil, 0, week); ok || !at.IsZero() {
		t.Fatalf("no slot at all: %v %v", at, ok)
	}
}

func TestRetryAt(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if got := retryAt(now, now.Add(time.Minute), time.Hour); !got.Equal(now.Add(minLimitRetry)) {
		t.Fatalf("at least minLimitRetry: %v", got)
	}
	if got := retryAt(now, now.Add(2*time.Hour), time.Hour); !got.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("when the slot frees: %v", got)
	}
	if got := retryAt(now, time.Time{}, time.Hour); !got.Equal(now.Add(time.Hour)) {
		t.Fatalf("never: after a window: %v", got)
	}
}

func TestUpstreamWait(t *testing.T) {
	for _, c := range []struct{ in, want time.Duration }{
		{0, time.Hour},                       // no or unparsable Retry-After
		{-time.Minute, time.Hour},            // a date in the past
		{time.Second, minLimitRetry},         // too eager
		{2 * time.Hour, 2 * time.Hour},       // as asked
		{5 * 24 * time.Hour, 24 * time.Hour}, // capped
	} {
		if got := upstreamWait(c.in); got != c.want {
			t.Errorf("%v: %v, want %v", c.in, got, c.want)
		}
	}
}

func TestRegisteredDomains(t *testing.T) {
	cases := []struct {
		sans []string
		want []string
	}{
		{[]string{"*.c1.example.org"}, []string{"example.org"}},
		{[]string{"*.dev.example.org", "dev.example.org"}, []string{"example.org"}},
		{[]string{"*.example.com", "example.com"}, []string{"example.com"}},
		{[]string{"x.example.co.uk"}, []string{"example.co.uk"}},
		{[]string{"*.example.net", "www.example.org"}, []string{"example.net", "example.org"}},
		{[]string{"co.uk"}, []string{"co.uk"}}, // a public suffix itself: kept as is
	}
	for _, c := range cases {
		if got := RegisteredDomains(c.sans); !slices.Equal(got, c.want) {
			t.Errorf("%v: %v, want %v", c.sans, got, c.want)
		}
	}
}
