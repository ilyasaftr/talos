-- Squashed schema for API Key Service (PostgreSQL — Klawu fork)
-- Column shapes match the OSS SQLite schema so row scanning stays compatible.

CREATE TABLE IF NOT EXISTS networks
(
    id         VARCHAR(36) PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS issued_api_keys
(
    nid                    VARCHAR(36)  NOT NULL,
    key_id                 VARCHAR(36)  NOT NULL,
    name                   VARCHAR(255) NOT NULL,
    token_prefix           VARCHAR(16)  NOT NULL,
    version                INTEGER      NOT NULL,
    actor_id               VARCHAR(255),
    scopes                 JSONB        NOT NULL,
    status                 INTEGER      NOT NULL,
    metadata               JSONB        NOT NULL,
    last_used_at           TIMESTAMPTZ,
    expires_at             TIMESTAMPTZ,
    created_at             TIMESTAMPTZ  NOT NULL,
    updated_at             TIMESTAMPTZ  NOT NULL,
    rate_limit_quota       BIGINT,
    rate_limit_window      BIGINT,
    revocation_reason      INTEGER      NOT NULL DEFAULT 0,
    revocation_reason_text VARCHAR(500),
    allowed_cidrs          JSONB,
    request_id             VARCHAR(36),
    visibility             INTEGER      NOT NULL DEFAULT 1,
    PRIMARY KEY (nid, key_id),
    FOREIGN KEY (nid) REFERENCES networks (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS imported_api_keys
(
    nid                    VARCHAR(36)  NOT NULL,
    key_id                 VARCHAR(64)  NOT NULL,
    name                   VARCHAR(255) NOT NULL,
    actor_id               VARCHAR(255),
    scopes                 JSONB        NOT NULL,
    status                 INTEGER      NOT NULL,
    metadata               JSONB        NOT NULL,
    last_used_at           TIMESTAMPTZ,
    expires_at             TIMESTAMPTZ,
    created_at             TIMESTAMPTZ  NOT NULL,
    updated_at             TIMESTAMPTZ  NOT NULL,
    rate_limit_quota       BIGINT,
    rate_limit_window      BIGINT,
    revocation_reason      INTEGER      NOT NULL DEFAULT 0,
    revocation_reason_text VARCHAR(500),
    allowed_cidrs          JSONB,
    request_id             VARCHAR(36),
    visibility             INTEGER      NOT NULL DEFAULT 1,
    PRIMARY KEY (nid, key_id),
    FOREIGN KEY (nid) REFERENCES networks (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_issued_api_keys_nid ON issued_api_keys (nid);
CREATE INDEX IF NOT EXISTS idx_issued_api_keys_actor_pagination
    ON issued_api_keys (actor_id, nid, status, created_at DESC, key_id DESC);
CREATE INDEX IF NOT EXISTS idx_issued_api_keys_expires
    ON issued_api_keys (expires_at, status, nid) WHERE expires_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_imported_api_keys_hash
    ON imported_api_keys (key_id, nid, status);
CREATE INDEX IF NOT EXISTS idx_imported_api_keys_nid ON imported_api_keys (nid);
CREATE INDEX IF NOT EXISTS idx_imported_api_keys_actor_pagination
    ON imported_api_keys (actor_id, nid, status, created_at DESC, key_id DESC);
CREATE INDEX IF NOT EXISTS idx_imported_api_keys_expires
    ON imported_api_keys (expires_at, status, nid) WHERE expires_at IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_issued_api_keys_request_id
    ON issued_api_keys (nid, request_id) WHERE request_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_imported_api_keys_request_id
    ON imported_api_keys (nid, request_id) WHERE request_id IS NOT NULL;
