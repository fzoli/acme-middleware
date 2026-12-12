package upstream

import (
	"net/http"
	"sync"
	"time"
)

// Paced returns a client whose requests are spaced at most perSecond a second (evenly, no burst), for a
// CA with a request rate limit (ZeroSSL: 7 per second). The limit is per client, so per instance: with
// several instances each needs its share. perSecond <= 0 returns the client unchanged.
func Paced(c *http.Client, perSecond int) *http.Client {
	if perSecond <= 0 {
		return c
	}
	next := c.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	out := *c
	out.Transport = &pacer{next: next, interval: time.Second / time.Duration(perSecond)}
	return &out
}

type pacer struct {
	next     http.RoundTripper
	interval time.Duration

	mu   sync.Mutex
	slot time.Time // start of the next free slot
}

func (p *pacer) RoundTrip(req *http.Request) (*http.Response, error) {
	p.mu.Lock()
	now := time.Now()
	at := p.slot
	if at.Before(now) {
		at = now
	}
	p.slot = at.Add(p.interval)
	p.mu.Unlock()
	if wait := time.Until(at); wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-req.Context().Done():
			t.Stop()
			return nil, req.Context().Err()
		}
	}
	return p.next.RoundTrip(req)
}
