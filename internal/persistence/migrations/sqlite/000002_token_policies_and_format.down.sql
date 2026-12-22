-- Drops the 000002 columns. Issued keys deleted by the up migration
-- are not restored.
DROP INDEX IF EXISTS idx_issued_api_keys_secret_hash;

ALTER TABLE issued_api_keys DROP COLUMN secret_hash;
ALTER TABLE issued_api_keys DROP COLUMN token_kind;
ALTER TABLE issued_api_keys DROP COLUMN policies;
ALTER TABLE issued_api_keys DROP COLUMN creator_id;
ALTER TABLE issued_api_keys DROP COLUMN creator_name;
ALTER TABLE issued_api_keys DROP COLUMN creator_email;

ALTER TABLE imported_api_keys DROP COLUMN token_kind;
ALTER TABLE imported_api_keys DROP COLUMN policies;
ALTER TABLE imported_api_keys DROP COLUMN creator_id;
ALTER TABLE imported_api_keys DROP COLUMN creator_name;
ALTER TABLE imported_api_keys DROP COLUMN creator_email;
