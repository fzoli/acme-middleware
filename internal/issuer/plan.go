// What an issuance asks the CA for ("replaces") and the name set budget.

package issuer

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/fzoli/acme-middleware/internal/dbq"
	"github.com/fzoli/acme-middleware/internal/registry"
	"github.com/fzoli/acme-middleware/internal/store"
)

// replacesFor is the ARI "replaces" of an issuance (RFC 9773): a key with a current certificate replaces
// it, when the CA offers ARI. A key never replaces another key's certificate. If the CA refuses it (e.g.
// "alreadyReplaced"), the order is opened again without it.
func (s *Service) replacesFor(hasCur bool, cur *dbq.Certificate) string {
	if hasCur && s.up.SupportsARI() {
		return cur.AriCertID
	}
	return ""
}

// checkBudget checks the name set budget (limits.go) for a name set key; nil when there is room or the
// key is registered (registered keys are not limited: the budget keeps room for them). It runs under the
// name locks, so concurrent issuances of the same names cannot both take the last slot.
func (s *Service) checkBudget(ctx context.Context, q *dbq.Queries, e *registry.Entry) (*refusal, error) {
	limit := s.opts.Limits.NameSetWeekly
	if !e.Dynamic || limit <= 0 {
		return nil, nil
	}
	now := s.now()
	names := e.SANKey()
	times, err := q.NameSetCertificateTimes(ctx, dbq.NameSetCertificateTimesParams{Names: &names, CreatedAt: store.TS(now.Add(-nameSetWindow))})
	if err != nil {
		return nil, err
	}
	reserved := s.reg.Get().FixedKeys(e.SANs)
	if free, ok := slotFree(tsTimes(times), limit-reserved, nameSetWindow); !ok {
		return &refusal{limit: limitNames, retry: retryAt(now, free, nameSetWindow),
			msg: fmt.Sprintf("%d certificates for %s in the last 7 days; of the name set budget of %d, %d are kept for the registered keys of these names",
				len(times), names, limit, reserved)}, nil
	}
	return nil, nil
}

func tsTimes(ts []pgtype.Timestamptz) []time.Time {
	out := make([]time.Time, len(ts))
	for i, t := range ts {
		out[i] = t.Time
	}
	return out
}
