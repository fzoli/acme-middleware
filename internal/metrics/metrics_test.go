package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestCountersStartAtZero(t *testing.T) {
	m := New()
	if n := testutil.CollectAndCount(m.Issuances); n != 3 {
		t.Fatalf("issuances series = %d, want 3", n)
	}
	want := 0
	for _, r := range RequestResults {
		want += len(r)
	}
	if n := testutil.CollectAndCount(m.Requests); n != want {
		t.Fatalf("requests series = %d, want %d", n, want)
	}
	if v := testutil.ToFloat64(m.Requests.WithLabelValues("cert", "served")); v != 0 {
		t.Fatalf("cert served = %v, want 0", v)
	}
	if n := testutil.CollectAndCount(m.ACMEProblems); n != len(ACMEEndpoints) {
		t.Fatalf("acme problem series = %d, want %d", n, len(ACMEEndpoints))
	}
	if n := testutil.CollectAndCount(m.AccountsCreated); n != 2 {
		t.Fatalf("accounts created series = %d, want 2", n)
	}
}
