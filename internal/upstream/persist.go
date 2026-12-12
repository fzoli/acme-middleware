package upstream

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dnspersist01"
)

// ChallengeDNSPersist01 selects the dns-persist-01 challenge (draft-ietf-acme-dns-persist-01).
const ChallengeDNSPersist01 = string(challenge.DNSPersist01)

// persistLabel prefixes the validation domain name of dns-persist-01.
const persistLabel = "_validation-persist."

// persistSolver answers dns-persist-01 challenges from TXT records published once by the domain owner:
//
//	_validation-persist.example.com. TXT "<issuer-domain-name>; accounturi=<account URL>; policy=wildcard"
//
// It never writes DNS. It checks that a record of this account exists before answering, so a missing record
// fails without a failed validation at the CA, and the error names the record to publish.
//
// It follows draft revision 01 (raw account URL in accounturi), the revision Google Trust Services
// implements. Revisions 02 and later replaced it with a key-bound digest (accountdigest): records and this
// code change when the CA moves to them.
type persistSolver struct {
	core       *api.Core
	accountURL string
	// issuer is the issuer-domain-name to use (DNS_PERSIST_ISSUER_DOMAIN_NAME); empty: any the CA offers.
	issuer string
	lookup func(ctx context.Context, fqdn string) ([]string, error)
	now    func() time.Time
}

func newPersistSolver(core *api.Core, accountURL, issuer string) *persistSolver {
	return &persistSolver{
		core:       core,
		accountURL: accountURL,
		issuer:     issuer,
		lookup: func(ctx context.Context, fqdn string) ([]string, error) {
			res, err := dnspersist01.DefaultClient().LookupTXT(ctx, fqdn)
			if err != nil {
				return nil, err
			}
			var out []string
			for _, r := range res.Records {
				out = append(out, r.Value)
			}
			return out, nil
		},
		now: time.Now,
	}
}

func (s *persistSolver) solve(ctx context.Context, authzs []acme.Authorization) error {
	for _, authz := range authzs {
		if authz.Status == acme.StatusValid {
			continue
		}
		if err := s.solveOne(ctx, authz); err != nil {
			return fmt.Errorf("%s: %w", authzName(authz), err)
		}
	}
	return nil
}

func authzName(authz acme.Authorization) string {
	if authz.Wildcard {
		return "*." + authz.Identifier.Value
	}
	return authz.Identifier.Value
}

func (s *persistSolver) solveOne(ctx context.Context, authz acme.Authorization) error {
	chlng, err := challenge.FindChallenge(challenge.DNSPersist01, authz)
	if err != nil {
		return fmt.Errorf("the CA offers no dns-persist-01 challenge: %w", err)
	}
	accountURI := chlng.AccountURI
	if accountURI == "" {
		accountURI = s.accountURL
	}
	issuers := chlng.IssuerDomainNames
	if s.issuer != "" {
		if !slices.Contains(issuers, s.issuer) {
			return fmt.Errorf("issuer-domain-name %q not offered by the CA (offered: %s)", s.issuer, strings.Join(issuers, ", "))
		}
		issuers = []string{s.issuer}
	}
	if len(issuers) == 0 {
		return errors.New("the dns-persist-01 challenge has no issuer-domain-names")
	}

	domain := strings.TrimSuffix(strings.ToLower(authz.Identifier.Value), ".")
	found, err := s.findRecord(ctx, domain, authz.Wildcard, issuers, accountURI)
	if err != nil {
		return err
	}
	if found == "" {
		return fmt.Errorf("no dns-persist-01 record for this account: publish %s%s. TXT %q",
			persistLabel, domain, PersistRecordValue(issuers[0], accountURI))
	}
	return s.validate(ctx, chlng)
}

// findRecord returns the validation domain name of a record that authorizes domain for the account: the
// record of the domain itself, else a policy=wildcard record of an ancestor (draft 01 section 6 lets the
// CA accept it; whether it does is the CA's choice). Empty: none.
func (s *persistSolver) findRecord(ctx context.Context, domain string, wildcard bool, issuers []string, accountURI string) (string, error) {
	labels := strings.Split(domain, ".")
	// Ancestors down to two labels: a record on a top-level domain is never the owner's.
	for i := 0; i == 0 || i <= len(labels)-2; i++ {
		name := strings.Join(labels[i:], ".")
		fqdn := persistLabel + name + "."
		values, err := s.lookup(ctx, fqdn)
		if err != nil {
			return "", fmt.Errorf("lookup %s: %w", fqdn, err)
		}
		for _, v := range values {
			r, err := parsePersistRecord(v)
			if err != nil || !slices.Contains(issuers, r.issuer) || r.accountURI != accountURI {
				continue
			}
			if !r.persistUntil.IsZero() && s.now().After(r.persistUntil) {
				continue
			}
			if (wildcard || i > 0) && !r.wildcard {
				continue
			}
			return fqdn, nil
		}
	}
	return "", nil
}

// validate answers the challenge and waits until the CA decides the authorization.
func (s *persistSolver) validate(ctx context.Context, chlng acme.Challenge) error {
	c, err := s.core.Challenges.New(ctx, chlng.URL)
	if err != nil {
		return fmt.Errorf("answer challenge: %w", err)
	}
	switch c.Status {
	case acme.StatusValid:
		return nil
	case acme.StatusInvalid:
		return challengeError(c.Error)
	}
	retry := c.RetryAfter
	for {
		if err := sleep(ctx, clampRetry(retry)); err != nil {
			return err
		}
		authz, err := s.core.Authorizations.Get(ctx, c.AuthorizationURL)
		if err != nil {
			return fmt.Errorf("poll authorization: %w", err)
		}
		switch authz.Status {
		case acme.StatusValid:
			return nil
		case acme.StatusPending, acme.StatusProcessing:
			continue
		}
		for _, ch := range authz.Challenges {
			if ch.Type == ChallengeDNSPersist01 && ch.Error != nil {
				return challengeError(ch.Error)
			}
		}
		return fmt.Errorf("authorization %s", authz.Status)
	}
}

func challengeError(pd *acme.ProblemDetails) error {
	if pd == nil {
		return errors.New("challenge invalid")
	}
	return fmt.Errorf("challenge invalid: %w", pd)
}

// PersistRecordValue is the TXT value authorizing accountURI at the CA of issuer for the domain, its
// subdomains and wildcards (draft 01 format).
func PersistRecordValue(issuer, accountURI string) string {
	return issuer + "; accounturi=" + accountURI + "; policy=wildcard"
}

type persistRecord struct {
	issuer       string
	accountURI   string
	wildcard     bool
	persistUntil time.Time
}

// parsePersistRecord parses an RFC 8659 issue-value: "issuer; tag=value; ...". Tags are case-insensitive,
// unknown tags are ignored, a repeated tag is malformed.
func parsePersistRecord(v string) (persistRecord, error) {
	fields := strings.Split(v, ";")
	r := persistRecord{issuer: strings.ToLower(strings.TrimSpace(fields[0]))}
	if r.issuer == "" {
		return r, errors.New("missing issuer-domain-name")
	}
	seen := map[string]bool{}
	for _, f := range fields[1:] {
		tag, val, ok := strings.Cut(strings.TrimSpace(f), "=")
		tag = strings.ToLower(strings.TrimSpace(tag))
		if !ok || tag == "" || seen[tag] {
			return r, fmt.Errorf("malformed parameter %q", f)
		}
		seen[tag] = true
		val = strings.TrimSpace(val)
		switch tag {
		case "accounturi":
			r.accountURI = val
		case "policy":
			r.wildcard = strings.EqualFold(val, "wildcard")
		case "persistuntil":
			ts, err := strconv.ParseInt(val, 10, 64)
			if err != nil {
				return r, fmt.Errorf("malformed persistUntil %q", val)
			}
			r.persistUntil = time.Unix(ts, 0)
		}
	}
	if r.accountURI == "" {
		return r, errors.New("missing accounturi")
	}
	return r, nil
}
