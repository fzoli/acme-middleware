package upstream

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/go-acme/lego/v5/acme/api"
)

// The certificate identifier a client computes (lego, RFC 9773) maps back to the stored serial, also
// with a leading zero byte in the DER integer.
func TestSerialFromARICertID(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, serial := range []string{"63a3b6873ae958855820eb40793529eff44", "ff00", "1"} {
		n, _ := new(big.Int).SetString(serial, 16)
		tmpl := &x509.Certificate{SerialNumber: n, AuthorityKeyId: []byte{1, 2, 3}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		id, err := api.MakeARICertID(leaf)
		if err != nil {
			t.Fatal(err)
		}
		if mine, _ := ARICertID(leaf); mine != id {
			t.Fatalf("ARICertID %q, lego %q", mine, id)
		}
		if got, err := SerialFromARICertID(id); err != nil || got != serial {
			t.Errorf("%s: %q %v", serial, got, err)
		}
	}
	for _, bad := range []string{"", "abc", ".AQ", "AQ.", "AQ.!!"} {
		if _, err := SerialFromARICertID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
