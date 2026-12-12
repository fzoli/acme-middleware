package upstream

import (
	"context"
	"testing"
	"time"
)

func TestParsePersistRecord(t *testing.T) {
	r, err := parsePersistRecord("pki.goog; AccountURI=https://ca/acct/1 ;policy=WILDCARD; persistUntil=1767225600; x=y")
	if err != nil {
		t.Fatal(err)
	}
	if r.issuer != "pki.goog" || r.accountURI != "https://ca/acct/1" || !r.wildcard || r.persistUntil.Unix() != 1767225600 {
		t.Fatalf("parsed %+v", r)
	}
	for _, bad := range []string{
		"", "pki.goog", "pki.goog; accounturi=a; accounturi=b", "pki.goog; accounturi", "pki.goog; accounturi=a;",
		"pki.goog; accounturi=a; persistUntil=soon",
	} {
		if _, err := parsePersistRecord(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestFindPersistRecord(t *testing.T) {
	const acct = "https://ca/acct/1"
	now := time.Unix(2_000_000_000, 0)
	records := map[string][]string{
		"_validation-persist.example.com.":       {"pki.goog; accounturi=" + acct + "; policy=wildcard"},
		"_validation-persist.exact.example.org.": {"pki.goog; accounturi=" + acct},
		"_validation-persist.other.example.net.": {"pki.goog; accounturi=https://ca/acct/2; policy=wildcard", "letsencrypt.org; accounturi=" + acct + "; policy=wildcard"},
		"_validation-persist.old.example.net.":   {"pki.goog; accounturi=" + acct + "; policy=wildcard; persistUntil=1999999999"},
	}
	s := &persistSolver{
		lookup: func(_ context.Context, fqdn string) ([]string, error) { return records[fqdn], nil },
		now:    func() time.Time { return now },
	}
	for _, tc := range []struct {
		domain   string
		wildcard bool
		want     string
	}{
		{"example.com", false, "_validation-persist.example.com."},
		{"example.com", true, "_validation-persist.example.com."},
		{"a.b.example.com", true, "_validation-persist.example.com."}, // ancestor with policy=wildcard
		{"exact.example.org", false, "_validation-persist.exact.example.org."},
		{"exact.example.org", true, ""},      // wildcard needs policy=wildcard
		{"sub.exact.example.org", false, ""}, // so does an ancestor
		{"other.example.net", false, ""},     // other account, other CA
		{"old.example.net", false, ""},       // persistUntil passed
		{"com", false, ""},
	} {
		got, err := s.findRecord(context.Background(), tc.domain, tc.wildcard, []string{"pki.goog"}, acct)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("%s wildcard=%v: %q, want %q", tc.domain, tc.wildcard, got, tc.want)
		}
	}
}
