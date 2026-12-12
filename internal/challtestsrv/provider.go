// Package challtestsrv is a DNS-01 provider writing TXT records into pebble-challtestsrv's management
// API. For tests against Pebble only; production uses Route 53.
package challtestsrv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge/dns01"
)

// Provider implements lego's challenge.Provider.
type Provider struct {
	BaseURL string
	Client  *http.Client
}

// New returns a provider for the management API at baseURL (e.g. http://challtestsrv:8055).
func New(baseURL string) *Provider {
	return &Provider{BaseURL: strings.TrimSuffix(baseURL, "/"), Client: &http.Client{Timeout: 10 * time.Second}}
}

// Present sets the challenge TXT record.
func (p *Provider) Present(ctx context.Context, domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(ctx, domain, keyAuth)
	return p.post(ctx, "/set-txt", map[string]string{"host": info.EffectiveFQDN, "value": info.Value})
}

// CleanUp removes the challenge TXT record.
func (p *Provider) CleanUp(ctx context.Context, domain, _, keyAuth string) error {
	info := dns01.GetChallengeInfo(ctx, domain, keyAuth)
	return p.post(ctx, "/clear-txt", map[string]string{"host": info.EffectiveFQDN})
}

// Timeout keeps the challenge fast in tests.
func (p *Provider) Timeout() (timeout, interval time.Duration) { return 30 * time.Second, time.Second }

func (p *Provider) post(ctx context.Context, path string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("challtestsrv %s: %s", path, resp.Status)
	}
	return nil
}
