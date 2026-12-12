package issuer

import (
	"fmt"
	"testing"
	"time"

	"github.com/fzoli/acme-middleware/internal/dbq"
	"github.com/fzoli/acme-middleware/internal/store"
)

func TestRenewAt(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	half := nb.Add(45 * 24 * time.Hour)
	c := dbq.Certificate{NotBefore: store.TS(nb), NotAfter: store.TS(nb.Add(90 * 24 * time.Hour)), RenewAt: store.TS(half)}
	if got := RenewAt(&c); !got.Equal(half) {
		t.Fatalf("without ARI: %v", got)
	}
	c.AriWindowStart = store.TS(nb.Add(60 * 24 * time.Hour)) // normal ARI window: later than half-life
	if got := RenewAt(&c); !got.Equal(half) {
		t.Fatalf("late ARI window must not delay: %v", got)
	}
	early := nb.Add(10 * 24 * time.Hour) // incident: ARI moves the window forward
	c.AriWindowStart = store.TS(early)
	if got := RenewAt(&c); !got.Equal(early) {
		t.Fatalf("early ARI window must win: %v", got)
	}
}

func TestRenewAtSpread(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	na := nb.Add(90 * 24 * time.Hour)
	from, to := nb.Add(time.Duration(0.45*float64(na.Sub(nb)))), nb.Add(time.Duration(0.55*float64(na.Sub(nb))))
	days := map[int]bool{}
	sum := 0.0
	const n = 1000
	for i := range n {
		serial := fmt.Sprintf("%x", 0x4a3b000000+i) // certificates issued together: neighbouring serials
		got := renewAt(serial, nb, na)
		if got.Before(from) || !got.Before(to) {
			t.Fatalf("serial %s: %v outside [%v, %v)", serial, got, from, to)
		}
		if !got.Equal(renewAt(serial, nb, na)) {
			t.Fatal("renewal time must depend only on the certificate")
		}
		days[int(got.Sub(nb).Hours()/24)] = true
		sum += got.Sub(nb).Hours() / 24
	}
	if len(days) < 9 {
		t.Fatalf("renewals of one batch fall on %d days, want them spread over 9-10", len(days))
	}
	if avg := sum / n; avg < 44 || avg > 46 {
		t.Fatalf("average renewal day %.1f, want about 45 (half of the lifetime)", avg)
	}
}

func TestIssuanceSlots(t *testing.T) {
	for _, c := range []struct{ pool, configured, want int }{
		{4, 0, 2}, {20, 0, 18}, {2, 0, 1}, {1, 0, 1}, {20, 5, 5}, {4, 3, 3},
	} {
		if got, err := IssuanceSlots(c.pool, c.configured); err != nil || got != c.want {
			t.Errorf("pool %d, configured %d: %d, %v; want %d", c.pool, c.configured, got, err, c.want)
		}
	}
	if _, err := IssuanceSlots(4, 4); err == nil {
		t.Error("4 issuances with a pool of 4 leave no connection for requests: want an error")
	}
}

func TestBackoff(t *testing.T) {
	s := &Service{opts: Options{BackoffBase: 5 * time.Minute, BackoffMax: time.Hour}}
	want := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour}
	for i, w := range want {
		if got := s.backoff(i + 1); got != w {
			t.Fatalf("failures=%d: %v, want %v", i+1, got, w)
		}
	}
}

func TestLockKeys(t *testing.T) {
	both := lockKeys([]string{"*.example.com", "example.com"})
	if len(both) != 1 {
		t.Fatalf("*.example.com and example.com share one DNS-01 record: %d locks", len(both))
	}
	wild := lockKeys([]string{"*.example.com"})
	if len(wild) != 1 || wild[0] != both[0] {
		t.Fatal("overlapping name sets must share the lock")
	}
	two := lockKeys([]string{"www.other.com", "*.example.com"})
	if len(two) != 2 || (two[0] != both[0] && two[1] != both[0]) {
		t.Fatalf("locks = %v", two)
	}
	again := lockKeys([]string{"*.example.com", "www.other.com"})
	if again[0] != two[0] || again[1] != two[1] {
		t.Fatal("locks must be taken in a fixed order")
	}
}
