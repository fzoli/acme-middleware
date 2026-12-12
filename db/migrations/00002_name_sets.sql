-- +goose Up

-- External account binding key id the account was created with; NULL: no EAB. Only EAB accounts may
-- use name sets (registered names without a fixed key).
ALTER TABLE acme_accounts ADD COLUMN eab_kid TEXT;

-- The client CSR of a finalized order (DER). For a name set the key is not registered: the order is the
-- only place the CSR is kept, and every instance must be able to run its issuance.
ALTER TABLE acme_orders ADD COLUMN csr BYTEA;

-- Name set of the certificate (sorted, comma separated), for the weekly per-name-set budget.
-- NULL for certificates issued before this migration.
ALTER TABLE certificates ADD COLUMN names TEXT;
CREATE INDEX certificates_names_idx ON certificates (names, created_at);

-- +goose Down
DROP INDEX certificates_names_idx;
ALTER TABLE certificates DROP COLUMN names;
ALTER TABLE acme_orders DROP COLUMN csr;
ALTER TABLE acme_accounts DROP COLUMN eab_kid;
