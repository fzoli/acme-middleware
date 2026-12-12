package upstream

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestPaced(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
	}))
	defer srv.Close()

	if c := srv.Client(); Paced(c, 0) != c {
		t.Fatal("0: the client unchanged")
	}
	c := Paced(srv.Client(), 20) // 50 ms apart
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := c.Get(srv.URL)
			if err != nil {
				t.Error(err)
				return
			}
			res.Body.Close()
		}()
	}
	wg.Wait()
	if len(times) != 10 {
		t.Fatalf("%d requests", len(times))
	}
	first, last := times[0], times[0]
	for _, at := range times {
		if at.Before(first) {
			first = at
		}
		if at.After(last) {
			last = at
		}
	}
	// 10 concurrent requests at 20 a second: at least 9 intervals of 50 ms.
	if d := last.Sub(first); d < 420*time.Millisecond {
		t.Fatalf("10 requests within %v, want them spaced over ~450 ms", d)
	}
}
