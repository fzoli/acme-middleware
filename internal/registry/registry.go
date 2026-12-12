// Package registry holds the registered CSRs and name sets: the authorization configuration of the
// middleware.
//
// A registered CSR binds one public key to one SAN set. Clients that present a CSR with the same public
// key and the same SAN set (signed by that key) are served.
//
// A registered name set (*.names file) is a SAN set without a fixed key: a CSR with exactly these names
// and any key is served, but only to authenticated clients (an ACME account created with the external
// account binding, or POST /cert with the API key). A registered key always wins: its CSR must request
// its own names.
package registry

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
)

// MaxKeysPerSANSet is the number of keys a SAN set may have at once (key rotation, parallel key types).
// It keeps the renewals of one name set below the upstream "5 certificates / week / same name set" limit.
const MaxKeysPerSANSet = 3

// Entry is one registered CSR.
type Entry struct {
	// KeyID identifies the public key: hex SHA-256 of its SubjectPublicKeyInfo.
	KeyID string
	// SANs is the sorted, lower-cased set of DNS names (subject CN included).
	SANs []string
	// CSR is the registered request, sent upstream as is.
	CSR *x509.CertificateRequest
	// File is the source file name, for logs.
	File string
	// Dynamic marks an entry built from a client CSR for a name set. It is not in the registry: it lives
	// as long as the order (or request) it was made for, and its certificates are not renewed proactively.
	Dynamic bool
}

// SANKey is the SAN set as one string, for grouping and labels.
func (e *Entry) SANKey() string { return strings.Join(e.SANs, ",") }

// ShortKeyID is a prefix of KeyID for logs and metric labels.
func (e *Entry) ShortKeyID() string { return e.KeyID[:16] }

// NameSet is a registered SAN set without a fixed key.
type NameSet struct {
	// SANs is the sorted, lower-cased set of DNS names.
	SANs []string
	// File is the source file name, for logs.
	File string
}

// SANKey is the SAN set as one string.
func (n *NameSet) SANKey() string { return strings.Join(n.SANs, ",") }

// Registry is an immutable set of registered CSRs and name sets.
type Registry struct {
	byKey    map[string]*Entry
	order    []*Entry
	nameSets map[string]*NameSet
	setOrder []*NameSet
}

// Lookup returns the entry of a public key (SubjectPublicKeyInfo DER).
func (r *Registry) Lookup(spki []byte) (*Entry, bool) {
	e, ok := r.byKey[KeyID(spki)]
	return e, ok
}

// ByKeyID returns the entry of a key id.
func (r *Registry) ByKeyID(id string) (*Entry, bool) {
	e, ok := r.byKey[id]
	return e, ok
}

// Entries returns all registered CSRs, in file name order.
func (r *Registry) Entries() []*Entry { return r.order }

// NameSets returns all registered name sets, in file name order.
func (r *Registry) NameSets() []*NameSet { return r.setOrder }

// FixedKeys is the number of registered keys with exactly this (normalized) SAN set.
func (r *Registry) FixedKeys(sans []string) int {
	n := 0
	for _, e := range r.order {
		if slices.Equal(e.SANs, sans) {
			n++
		}
	}
	return n
}

// Allows reports whether an order for these (normalized) names can be served: a registered key has
// exactly these names, or a name set has and the client is authenticated.
func (r *Registry) Allows(sans []string, authenticated bool) bool {
	if r.FixedKeys(sans) > 0 {
		return true
	}
	_, ok := r.nameSets[strings.Join(sans, ",")]
	return ok && authenticated
}

// KeyID derives the key id from a SubjectPublicKeyInfo DER.
func KeyID(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

// NormalizeNames lower-cases, de-duplicates and sorts DNS names.
func NormalizeNames(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
		if n != "" {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// CSRNames returns the normalized name set of a CSR: subject CN plus DNS SANs.
func CSRNames(csr *x509.CertificateRequest) []string {
	names := slices.Clone(csr.DNSNames)
	if csr.Subject.CommonName != "" {
		names = append(names, csr.Subject.CommonName)
	}
	return NormalizeNames(names)
}

// ErrUnknownKey, ErrSANMismatch, ErrBadSignature, ErrUnsupported and ErrNotAuthenticated are the
// reasons a client CSR is refused.
var (
	ErrUnknownKey       = errors.New("public key is not registered")
	ErrNotAuthenticated = errors.New("names without a registered key are served only to authenticated clients (external account binding or API key)")
	ErrSANMismatch      = errors.New("requested names differ from the names registered for the key")
	ErrBadSignature     = errors.New("invalid CSR signature")
	ErrUnsupported      = errors.New("CSR requests unsupported content")
)

// Match checks a client CSR against the registry: valid signature, then either a registered public key
// with exactly its registered SAN set, or (for an authenticated client) any supported key with exactly
// the names of a name set. In the second case the returned entry is a new Dynamic one.
func (r *Registry) Match(csr *x509.CertificateRequest, authenticated bool) (*Entry, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	if len(csr.IPAddresses) > 0 || len(csr.EmailAddresses) > 0 || len(csr.URIs) > 0 {
		return nil, ErrUnsupported
	}
	names := CSRNames(csr)
	if e, ok := r.Lookup(csr.RawSubjectPublicKeyInfo); ok {
		if !bytes.Equal(e.CSR.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
			return nil, ErrUnknownKey
		}
		if !slices.Equal(e.SANs, names) {
			return nil, ErrSANMismatch
		}
		return e, nil
	}
	ns, ok := r.nameSets[strings.Join(names, ",")]
	if !ok {
		return nil, ErrUnknownKey
	}
	if !authenticated {
		return nil, ErrNotAuthenticated
	}
	if err := CheckKeyType(csr); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	return &Entry{KeyID: KeyID(csr.RawSubjectPublicKeyInfo), SANs: names, CSR: csr, File: ns.File, Dynamic: true}, nil
}

// LoadDir reads every *.pem / *.csr file of dir as one PEM CSR and every *.names file as one name set,
// and validates the whole.
func LoadDir(dir string) (*Registry, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read CSR dir: %w", err)
	}
	var entries []*Entry
	var sets []*NameSet
	for _, f := range files {
		if f.IsDir() || strings.HasPrefix(f.Name(), ".") {
			continue
		}
		ext := filepath.Ext(f.Name())
		if ext != ".pem" && ext != ".csr" && ext != ".names" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			return nil, err
		}
		if ext == ".names" {
			ns, err := ParseNameSet(f.Name(), data)
			if err != nil {
				return nil, err
			}
			sets = append(sets, ns)
			continue
		}
		e, err := ParseEntry(f.Name(), data)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return New(entries, sets)
}

// ParseNameSet parses a *.names file: DNS names separated by white space, commas or new lines; "#"
// starts a comment.
func ParseNameSet(name string, data []byte) (*NameSet, error) {
	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		names = append(names, strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' })...)
	}
	names = NormalizeNames(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("%s: no DNS names", name)
	}
	for _, n := range names {
		if err := checkDNSName(n); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return &NameSet{SANs: names, File: name}, nil
}

// checkDNSName accepts lower-case host names, with an optional leading "*." label.
func checkDNSName(n string) error {
	host := strings.TrimPrefix(n, "*.")
	labels := strings.Split(host, ".")
	if len(labels) < 2 || len(n) > 253 {
		return fmt.Errorf("invalid DNS name %q", n)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return fmt.Errorf("invalid DNS name %q", n)
		}
		for _, c := range l {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("invalid DNS name %q", n)
			}
		}
	}
	return nil
}

// ParseEntry parses and checks one registered CSR.
func ParseEntry(name string, data []byte) (*Entry, error) {
	csr, err := ParseCSRPEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%s: %w: %v", name, ErrBadSignature, err)
	}
	if err := CheckKeyType(csr); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if len(csr.IPAddresses) > 0 || len(csr.EmailAddresses) > 0 || len(csr.URIs) > 0 {
		return nil, fmt.Errorf("%s: %w: only DNS names are supported", name, ErrUnsupported)
	}
	sans := CSRNames(csr)
	if len(sans) == 0 {
		return nil, fmt.Errorf("%s: CSR has no DNS names", name)
	}
	return &Entry{KeyID: KeyID(csr.RawSubjectPublicKeyInfo), SANs: sans, CSR: csr, File: name}, nil
}

// New validates a set of entries and name sets: unique keys, at most MaxKeysPerSANSet keys per SAN set,
// unique name sets. A name set may have the same names as registered keys.
func New(entries []*Entry, sets []*NameSet) (*Registry, error) {
	r := &Registry{byKey: map[string]*Entry{}, nameSets: map[string]*NameSet{}}
	sort.Slice(sets, func(i, j int) bool { return sets[i].File < sets[j].File })
	for _, ns := range sets {
		if prev, ok := r.nameSets[ns.SANKey()]; ok {
			return nil, fmt.Errorf("%s: names %s already registered by %s", ns.File, ns.SANKey(), prev.File)
		}
		r.nameSets[ns.SANKey()] = ns
		r.setOrder = append(r.setOrder, ns)
	}
	perSet := map[string]int{}
	sort.Slice(entries, func(i, j int) bool { return entries[i].File < entries[j].File })
	for _, e := range entries {
		if prev, ok := r.byKey[e.KeyID]; ok {
			return nil, fmt.Errorf("%s: public key already registered by %s", e.File, prev.File)
		}
		perSet[e.SANKey()]++
		if perSet[e.SANKey()] > MaxKeysPerSANSet {
			return nil, fmt.Errorf("%s: more than %d keys for names %s", e.File, MaxKeysPerSANSet, e.SANKey())
		}
		r.byKey[e.KeyID] = e
		r.order = append(r.order, e)
	}
	return r, nil
}

// ParseCSRPEM parses a single PEM "CERTIFICATE REQUEST" block.
func ParseCSRPEM(data []byte) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST" {
		return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
	}
	return x509.ParseCertificateRequest(block.Bytes)
}

// CheckKeyType accepts the key types the upstream CA (Let's Encrypt) issues for.
// The middleware itself does not depend on the key type: keys are compared as SubjectPublicKeyInfo bytes.
func CheckKeyType(csr *x509.CertificateRequest) error {
	switch k := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		switch k.N.BitLen() {
		case 2048, 3072, 4096:
			return nil
		}
		return fmt.Errorf("unsupported RSA key size %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() || k.Curve == elliptic.P384() {
			return nil
		}
		return fmt.Errorf("unsupported ECDSA curve %s", k.Curve.Params().Name)
	default:
		return fmt.Errorf("unsupported public key type %T", csr.PublicKey)
	}
}

// Holder keeps the active registry and replaces it on reload. A failed reload keeps the previous one.
type Holder struct {
	dir string
	cur atomic.Pointer[Registry]
}

// NewHolder loads dir; the first load must succeed.
func NewHolder(dir string) (*Holder, error) {
	h := &Holder{dir: dir}
	if err := h.Reload(); err != nil {
		return nil, err
	}
	return h, nil
}

// NewStaticHolder wraps a fixed registry (tests).
func NewStaticHolder(r *Registry) *Holder {
	h := &Holder{}
	h.cur.Store(r)
	return h
}

// Get returns the active registry.
func (h *Holder) Get() *Registry { return h.cur.Load() }

// Reload re-reads the directory.
func (h *Holder) Reload() error {
	r, err := LoadDir(h.dir)
	if err != nil {
		return err
	}
	h.cur.Store(r)
	return nil
}
