-- Migration v2 test fixtures (SQLite dialect)
-- {{.NID}} is replaced at test time with the actual network ID.
--
-- Migration 000002 deletes issued keys in the retired v1 format, so the
-- v1 issued fixtures are gone. These rows re-create the same key IDs in
-- the checksummed format (secret_hash + token_kind + policies + creator)
-- so the round-trip snapshots exercise the v2 columns. The imported v1
-- fixture survives the migration untouched.

-- Active user token bound to org-a
INSERT INTO issued_api_keys (
    nid, key_id, name, token_prefix, version, actor_id, scopes, status, metadata,
    last_used_at, expires_at, created_at, updated_at,
    rate_limit_quota, rate_limit_window,
    revocation_reason, revocation_reason_text, allowed_cidrs, request_id, visibility,
    secret_hash, token_kind, policies, creator_id, creator_name, creator_email
) VALUES (
    '{{.NID}}', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
    'Active Key', 'klawu_uat', 2, 'user:user-1',
    CAST('["com.klawu.billing.read","com.klawu.billing.write"]' AS BLOB), 1, CAST('{"env":"prod"}' AS BLOB),
    '2024-01-15 11:00:00', NULL, '2024-01-15 10:00:00', '2024-01-15 10:00:00',
    1000, 60,
    0, NULL, CAST('["10.0.0.0/8"]' AS BLOB), 'req-aaaa-1111', 1,
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1,
    CAST('[{"permissions":["com.klawu.billing.read","com.klawu.billing.write"],"organization_ids":["org-a"]}]' AS BLOB),
    'user-1', 'User One', 'user1@example.com'
);

-- Revoked user token
INSERT INTO issued_api_keys (
    nid, key_id, name, token_prefix, version, actor_id, scopes, status, metadata,
    last_used_at, expires_at, created_at, updated_at,
    rate_limit_quota, rate_limit_window,
    revocation_reason, revocation_reason_text, allowed_cidrs, request_id, visibility,
    secret_hash, token_kind, policies, creator_id, creator_name, creator_email
) VALUES (
    '{{.NID}}', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    'Revoked Key', 'klawu_uat', 2, 'user:user-1',
    CAST('["com.klawu.billing.read"]' AS BLOB), 2, CAST('{}' AS BLOB),
    NULL, NULL, '2024-01-15 10:00:00', '2024-01-15 12:00:00',
    NULL, NULL,
    3, 'superseded by new key', CAST('[]' AS BLOB), NULL, 1,
    'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 1,
    CAST('[{"permissions":["com.klawu.billing.read"],"organization_ids":["org-a"]}]' AS BLOB),
    'user-1', 'User One', 'user1@example.com'
);

-- Expired account token, public visibility
INSERT INTO issued_api_keys (
    nid, key_id, name, token_prefix, version, actor_id, scopes, status, metadata,
    last_used_at, expires_at, created_at, updated_at,
    rate_limit_quota, rate_limit_window,
    revocation_reason, revocation_reason_text, allowed_cidrs, request_id, visibility,
    secret_hash, token_kind, policies, creator_id, creator_name, creator_email
) VALUES (
    '{{.NID}}', 'cccccccc-cccc-cccc-cccc-cccccccccccc',
    'Expired Key', 'klawu_oat', 2, 'org:org-a',
    CAST('["com.klawu.billing.read"]' AS BLOB), 3, CAST('{}' AS BLOB),
    NULL, '2023-12-31 00:00:00', '2023-12-01 10:00:00', '2023-12-01 10:00:00',
    NULL, NULL,
    0, NULL, CAST('[]' AS BLOB), NULL, 2,
    'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 2,
    CAST('[{"permissions":["com.klawu.billing.read"],"organization_ids":["org-a"]}]' AS BLOB),
    'user-1', 'User One', 'user1@example.com'
);
