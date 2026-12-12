package acmeserver

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestNonce(t *testing.T) {
	s := &Server{cfg: Config{NonceKey: []byte("key-1"), NonceLifetime: time.Hour}}
	n := s.newNonce()
	exp, ok := s.checkNonce(n)
	if !ok {
		t.Fatal("fresh nonce refused")
	}
	if d := time.Until(exp); d < 59*time.Minute || d > time.Hour {
		t.Fatalf("expiry in %v, want ~1h", d)
	}
	if n2 := s.newNonce(); n2 == n {
		t.Fatal("nonces repeat")
	}

	// Another instance with the same key accepts it; one with another key does not.
	if _, ok := (&Server{cfg: Config{NonceKey: []byte("key-1")}}).checkNonce(n); !ok {
		t.Fatal("same key refused the nonce")
	}
	if _, ok := (&Server{cfg: Config{NonceKey: []byte("key-2")}}).checkNonce(n); ok {
		t.Fatal("other key accepted the nonce")
	}

	b, _ := base64.RawURLEncoding.DecodeString(n)
	b[0] ^= 1 // tampered expiry
	if _, ok := s.checkNonce(base64.RawURLEncoding.EncodeToString(b)); ok {
		t.Fatal("tampered nonce accepted")
	}
	for _, bad := range []string{"", "x", "not base64!", base64.RawURLEncoding.EncodeToString(make([]byte, nonceRawLen))} {
		if _, ok := s.checkNonce(bad); ok {
			t.Fatalf("nonce %q accepted", bad)
		}
	}

	expired := &Server{cfg: Config{NonceKey: []byte("key-1"), NonceLifetime: -time.Second}}
	if _, ok := expired.checkNonce(expired.newNonce()); ok {
		t.Fatal("expired nonce accepted")
	}
}
