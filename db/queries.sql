-- name: TryAdvisoryXactLock :one
SELECT pg_try_advisory_xact_lock(sqlc.arg(lock_key)::bigint)::boolean AS locked;

-- name: CurrentCertificate :one
SELECT *
FROM certificates
WHERE key_id = $1
  AND not_after > now()
  AND revoked_at IS NULL
ORDER BY not_before DESC, id DESC
LIMIT 1;

-- name: GetCertificate :one
SELECT * FROM certificates WHERE id = $1;

-- name: GetCertificateBySerial :one
SELECT * FROM certificates WHERE serial = $1;

-- name: ListLiveCertificatesForKey :many
SELECT *
FROM certificates
WHERE key_id = $1
  AND not_after > now()
  AND revoked_at IS NULL
ORDER BY not_before DESC, id DESC;

-- name: ListCurrentCertificates :many
SELECT DISTINCT ON (key_id) *
FROM certificates
WHERE not_after > now()
  AND revoked_at IS NULL
ORDER BY key_id, not_before DESC, id DESC;

-- name: InsertCertificate :one
-- Runs in the issuance transaction: clock_timestamp(), not now() (= start of the transaction, minutes earlier).
INSERT INTO certificates (key_id, serial, ari_cert_id, chain_pem, not_before, not_after, renew_at,
                          ari_window_start, ari_window_end, ari_explanation_url, ari_next_check, names,
                          kind, replaces, dynamic, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, clock_timestamp())
RETURNING *;

-- name: NameSetCertificateTimes :many
-- Issue times of the certificates of one name set since a time, oldest first: the name set budget
-- (revoked ones count too: the CA counted them).
SELECT created_at FROM certificates
WHERE names = $1 AND created_at > $2
ORDER BY created_at;

-- name: UpdateCertificateARI :exec
UPDATE certificates
SET ari_window_start    = $2,
    ari_window_end      = $3,
    ari_explanation_url = $4,
    ari_next_check      = $5
WHERE id = $1;

-- name: PostponeCertificateARI :exec
UPDATE certificates SET ari_next_check = $2 WHERE id = $1;

-- name: MarkCertificateRevoked :exec
UPDATE certificates SET revoked_at = now() WHERE id = $1;

-- name: DeleteExpiredCertificates :execrows
DELETE FROM certificates WHERE not_after < $1;

-- name: GetIssuanceState :one
SELECT * FROM issuance_state WHERE key_id = $1;

-- name: SetIssuanceOrder :exec
INSERT INTO issuance_state (key_id, order_url, order_started_at, last_attempt_at)
VALUES ($1, $2, now(), now())
ON CONFLICT (key_id) DO UPDATE
    SET order_url        = excluded.order_url,
        order_started_at = excluded.order_started_at,
        last_attempt_at  = excluded.last_attempt_at;

-- name: RecordIssuanceSuccess :exec
-- Runs in the issuance transaction: clock_timestamp(), not now() (= start of the transaction, minutes earlier).
INSERT INTO issuance_state (key_id, last_attempt_at, last_success_at, consecutive_failures)
VALUES ($1, clock_timestamp(), clock_timestamp(), 0)
ON CONFLICT (key_id) DO UPDATE
    SET order_url            = NULL,
        order_started_at     = NULL,
        last_success_at      = clock_timestamp(),
        consecutive_failures = 0,
        backoff_until        = NULL;

-- name: RecordIssuanceFailure :one
INSERT INTO issuance_state (key_id, last_attempt_at, last_error, last_error_at, consecutive_failures)
VALUES ($1, now(), $2, now(), 1)
ON CONFLICT (key_id) DO UPDATE
    SET order_url            = CASE WHEN sqlc.arg(keep_order)::boolean THEN issuance_state.order_url END,
        order_started_at     = CASE WHEN sqlc.arg(keep_order)::boolean THEN issuance_state.order_started_at END,
        last_error           = excluded.last_error,
        last_error_at        = excluded.last_error_at,
        consecutive_failures = issuance_state.consecutive_failures + 1
RETURNING consecutive_failures;

-- name: SetIssuanceBackoff :exec
UPDATE issuance_state SET backoff_until = $2 WHERE key_id = $1;

-- name: RecordRateLimited :exec
-- A refusal by the middleware's own rate limits: no upstream request was made, so it is not a failure
-- (consecutive_failures unchanged); the next attempt waits until a slot frees up.
INSERT INTO issuance_state (key_id, last_attempt_at, last_error, last_error_at, backoff_until)
VALUES ($1, now(), $2, now(), $3)
ON CONFLICT (key_id) DO UPDATE
    SET last_error    = excluded.last_error,
        last_error_at = excluded.last_error_at,
        backoff_until = excluded.backoff_until;

-- name: GetAccount :one
SELECT * FROM acme_accounts WHERE id = $1;

-- name: GetAccountByThumbprint :one
SELECT * FROM acme_accounts WHERE thumbprint = $1;

-- name: InsertAccount :one
INSERT INTO acme_accounts (thumbprint, jwk, eab_kid)
VALUES ($1, $2, $3)
ON CONFLICT (thumbprint) DO UPDATE SET thumbprint = excluded.thumbprint
RETURNING *;

-- name: DeactivateAccount :exec
UPDATE acme_accounts SET status = 'deactivated' WHERE id = $1;

-- name: InsertOrder :one
INSERT INTO acme_orders (id, account_id, identifiers, status, expires_at)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: GetOrder :one
SELECT * FROM acme_orders WHERE id = $1;

-- name: FinalizeOrder :one
UPDATE acme_orders
SET status = 'processing', key_id = $2, csr = $3, finalized_at = now()
WHERE id = $1 AND status = 'ready'
RETURNING *;

-- name: CompleteOrder :one
UPDATE acme_orders
SET status = 'valid', certificate_id = $2
WHERE id = $1 AND status = 'processing'
RETURNING *;

-- name: FailOrder :one
UPDATE acme_orders
SET status = 'invalid', error = $2
WHERE id = $1 AND status IN ('ready', 'processing')
RETURNING *;

-- name: DeleteExpiredOrders :execrows
DELETE FROM acme_orders WHERE expires_at < $1;

-- name: ConsumeNonce :execrows
-- Records a used anti-replay nonce until it expires (nonces are issued statelessly: acmeserver/nonce.go).
-- 0 rows: the nonce was used before (replay).
INSERT INTO acme_nonces (nonce, expires_at) VALUES ($1, $2) ON CONFLICT (nonce) DO NOTHING;

-- name: DeleteExpiredNonces :execrows
DELETE FROM acme_nonces WHERE expires_at < now();

-- name: InsertServeLog :exec
INSERT INTO serve_log (entrypoint, result, key_id, certificate_id, remote_addr, detail)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: DeleteOldServeLog :execrows
DELETE FROM serve_log WHERE at < $1;

-- name: SetAccountEAB :exec
-- Binds an existing account (created without EAB) to an external account key.
UPDATE acme_accounts SET eab_kid = $2 WHERE id = $1 AND eab_kid IS NULL;

-- name: NameSetCertificateCounts :many
-- Certificates per name set issued since a time (usage of the per-name-set limit, for the warnings).
SELECT names::text AS names, count(*)::int AS certificates FROM certificates
WHERE names IS NOT NULL AND created_at > $1
GROUP BY names;

-- name: NewNameSets :many
-- Name sets whose first stored certificate is newer than a time: new name sets for the CA's
-- per-registered-domain limit (approximate: a name set whose certificates were all deleted counts again).
SELECT names::text AS names FROM certificates
WHERE names IS NOT NULL
GROUP BY names
HAVING min(created_at) > $1;

-- name: NameSetIssuedBefore :one
-- Whether the name set had a certificate before (kept until CertRetention after expiry): kind of an order.
SELECT EXISTS (SELECT 1 FROM certificates WHERE names = $1)::boolean AS issued;

-- name: InsertUpstreamOrder :exec
-- Audit log of the upstream orders (also the ones that failed later).
INSERT INTO upstream_orders (order_url, key_id, names, domains, kind, replaces)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: CountUpstreamOrders :one
-- Upstream orders opened since a time (the account's orders: usage of the CA's account limit).
SELECT count(*)::int FROM upstream_orders WHERE created_at > $1;

-- name: DeleteOldUpstreamOrders :execrows
DELETE FROM upstream_orders WHERE created_at < $1;
