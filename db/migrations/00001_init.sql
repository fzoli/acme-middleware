-- +goose Up

-- Certificates issued by the upstream CA, per registered public key.
-- The newest live row of a key is its current certificate; older live rows stay
-- servable until they expire.
CREATE TABLE certificates (
    id                  BIGSERIAL PRIMARY KEY,
    key_id              TEXT        NOT NULL,
    serial              TEXT        NOT NULL UNIQUE,
    ari_cert_id         TEXT        NOT NULL,
    chain_pem           TEXT        NOT NULL,
    not_before          TIMESTAMPTZ NOT NULL,
    not_after           TIMESTAMPTZ NOT NULL,
    -- Half of the lifetime: the regular proactive renewal time.
    half_life_at        TIMESTAMPTZ NOT NULL,
    ari_window_start    TIMESTAMPTZ,
    ari_window_end      TIMESTAMPTZ,
    ari_explanation_url TEXT,
    ari_next_check      TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX certificates_key_idx ON certificates (key_id, not_before DESC, id DESC);

-- Upstream issuance state per registered public key.
CREATE TABLE issuance_state (
    key_id               TEXT PRIMARY KEY,
    -- Upstream order in progress, so a restarted instance can resume it.
    order_url            TEXT,
    order_started_at     TIMESTAMPTZ,
    last_attempt_at      TIMESTAMPTZ,
    last_success_at      TIMESTAMPTZ,
    last_error           TEXT,
    last_error_at        TIMESTAMPTZ,
    consecutive_failures INT NOT NULL DEFAULT 0,
    backoff_until        TIMESTAMPTZ
);

-- ACME server side: client accounts.
CREATE TABLE acme_accounts (
    id         BIGSERIAL PRIMARY KEY,
    thumbprint TEXT        NOT NULL UNIQUE,
    jwk        TEXT        NOT NULL,
    status     TEXT        NOT NULL DEFAULT 'valid',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ACME server side: client orders.
CREATE TABLE acme_orders (
    id             TEXT PRIMARY KEY,
    account_id     BIGINT      NOT NULL REFERENCES acme_accounts (id) ON DELETE CASCADE,
    identifiers    TEXT[]      NOT NULL,
    status         TEXT        NOT NULL,
    key_id         TEXT,
    certificate_id BIGINT REFERENCES certificates (id) ON DELETE SET NULL,
    error          TEXT,
    finalized_at   TIMESTAMPTZ,
    expires_at     TIMESTAMPTZ NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX acme_orders_expires_idx ON acme_orders (expires_at);

-- ACME server side: anti-replay nonces (shared between instances).
CREATE TABLE acme_nonces (
    nonce      TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX acme_nonces_expires_idx ON acme_nonces (expires_at);

-- Serving log: every certificate request answered (or refused).
CREATE TABLE serve_log (
    id             BIGSERIAL PRIMARY KEY,
    at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    entrypoint     TEXT        NOT NULL,
    result         TEXT        NOT NULL,
    key_id         TEXT,
    certificate_id BIGINT,
    remote_addr    TEXT,
    detail         TEXT
);
CREATE INDEX serve_log_at_idx ON serve_log (at);

-- +goose Down
DROP TABLE serve_log;
DROP TABLE acme_nonces;
DROP TABLE acme_orders;
DROP TABLE acme_accounts;
DROP TABLE issuance_state;
DROP TABLE certificates;
