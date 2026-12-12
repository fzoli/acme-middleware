package acmeserver

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"time"
)

// Anti-replay nonces are stateless: base64url(expiry (8 bytes, unix seconds) || random (16) || MAC (16)),
// the MAC a truncated HMAC-SHA256 of the first 24 bytes under the nonce key. Handing one out writes
// nothing; verify records a nonce as used (until its expiry) only after the request signature checked
// out, so requests without a valid account or account key never write to the database. Every instance
// derives the same nonce key, so a nonce from one instance is accepted by the others.
const (
	nonceRandLen = 16
	nonceMACLen  = 16
	nonceRawLen  = 8 + nonceRandLen + nonceMACLen
)

func (s *Server) newNonce() string {
	b := make([]byte, nonceRawLen)
	binary.BigEndian.PutUint64(b, uint64(time.Now().Add(s.cfg.NonceLifetime).Unix()))
	_, _ = rand.Read(b[8 : 8+nonceRandLen])
	copy(b[8+nonceRandLen:], s.nonceMAC(b[:8+nonceRandLen]))
	return base64.RawURLEncoding.EncodeToString(b)
}

// checkNonce reports whether n was issued by an instance with this nonce key and has not expired, and
// returns its expiry. It does not tell whether it was used before (that is the database's part).
func (s *Server) checkNonce(n string) (time.Time, bool) {
	b, err := base64.RawURLEncoding.DecodeString(n)
	if err != nil || len(b) != nonceRawLen {
		return time.Time{}, false
	}
	if !hmac.Equal(b[8+nonceRandLen:], s.nonceMAC(b[:8+nonceRandLen])) {
		return time.Time{}, false
	}
	exp := time.Unix(int64(binary.BigEndian.Uint64(b)), 0)
	if !time.Now().Before(exp) {
		return time.Time{}, false
	}
	return exp, true
}

func (s *Server) nonceMAC(data []byte) []byte {
	m := hmac.New(sha256.New, s.cfg.NonceKey)
	m.Write(data)
	return m.Sum(nil)[:nonceMACLen]
}
