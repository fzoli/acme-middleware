// Package pemutil parses PEM certificate chains.
package pemutil

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// ParseChain parses all CERTIFICATE blocks; the first is the leaf.
func ParseChain(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate in PEM data")
	}
	return certs, nil
}

// Leaf returns the first certificate of a chain.
func Leaf(data []byte) (*x509.Certificate, error) {
	certs, err := ParseChain(data)
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}
