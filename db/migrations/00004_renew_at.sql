-- +goose Up

-- The proactive renewal time is no longer half of the lifetime: each certificate renews at a point of
-- its lifetime spread over [0.45, 0.55) by its serial, so certificates issued together are renewed days
-- apart (README "Proactive renewal"). Same formula as renewAt in internal/issuer/renew.go: the first
-- 4 bytes of SHA-256(serial) as a fraction.
ALTER TABLE certificates RENAME COLUMN half_life_at TO renew_at;
UPDATE certificates
SET renew_at = not_before + (not_after - not_before)
    * (0.45 + 0.10 * ('x' || substr(encode(sha256(convert_to(serial, 'UTF8')), 'hex'), 1, 8))::bit(32)::bigint / 4294967296.0);

-- +goose Down
UPDATE certificates SET renew_at = not_before + (not_after - not_before) / 2;
ALTER TABLE certificates RENAME COLUMN renew_at TO half_life_at;
