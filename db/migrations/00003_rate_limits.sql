-- +goose Up

-- Upstream (Let's Encrypt) order kind, as the CA's rate limits see it (README "Rate limits"):
--   new      no certificate of the name set yet: counts for every limit
--   renewal  same name set as an earlier certificate: counts only for the per-name-set limit
--   ari      "replaces" an earlier certificate not replaced before (RFC 9773): counts for no limit
-- NULL for certificates issued before this migration (counted as non-ARI).
ALTER TABLE certificates ADD COLUMN kind TEXT;
-- ARI certificate id of the certificate this one replaced (kind = 'ari'). A certificate is replaced at most once.
ALTER TABLE certificates ADD COLUMN replaces TEXT;
-- Whether the key is a name set key (not registered): name set requests never replace a registered key's certificate.
ALTER TABLE certificates ADD COLUMN dynamic BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX certificates_replaces_idx ON certificates (replaces) WHERE replaces IS NOT NULL;

-- Every order opened upstream (also the ones that failed later: the CA counts them), for the
-- per-registered-domain and per-account limits. Kept for 8 days.
CREATE TABLE upstream_orders (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    order_url  TEXT        NOT NULL,
    key_id     TEXT        NOT NULL,
    names      TEXT        NOT NULL,
    -- Registered domains of the names (Public Suffix List).
    domains    TEXT[]      NOT NULL,
    kind       TEXT        NOT NULL,
    replaces   TEXT
);
CREATE INDEX upstream_orders_created_idx ON upstream_orders (created_at);
CREATE INDEX upstream_orders_url_idx ON upstream_orders (order_url);

-- +goose Down
DROP TABLE upstream_orders;
DROP INDEX certificates_replaces_idx;
ALTER TABLE certificates DROP COLUMN dynamic;
ALTER TABLE certificates DROP COLUMN replaces;
ALTER TABLE certificates DROP COLUMN kind;
