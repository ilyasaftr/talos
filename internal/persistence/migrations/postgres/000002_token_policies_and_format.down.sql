-- Drops the 000002 columns. Issued keys deleted by the up migration
-- are not restored.
DROP INDEX IF EXISTS idx_issued_api_keys_policies;
DROP INDEX IF EXISTS idx_issued_api_keys_secret_hash;

ALTER TABLE issued_api_keys
    DROP COLUMN secret_hash,
    DROP COLUMN token_kind,
    DROP COLUMN policies,
    DROP COLUMN creator_id,
    DROP COLUMN creator_name,
    DROP COLUMN creator_email;

ALTER TABLE imported_api_keys
    DROP COLUMN token_kind,
    DROP COLUMN policies,
    DROP COLUMN creator_id,
    DROP COLUMN creator_name,
    DROP COLUMN creator_email;
