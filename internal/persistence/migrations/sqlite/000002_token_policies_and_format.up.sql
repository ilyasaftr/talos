-- Checksummed klawu_uat_/klawu_oat_/klawu_pat_ tokens, per-organization
-- policies, and creator attribution.
--
-- Breaking, no backward compatibility: issued keys in the retired v1
-- format are deleted. Their secrets were never stored, so they cannot
-- be converted to the hash-only format; holders must re-mint.
DELETE FROM issued_api_keys;

ALTER TABLE issued_api_keys ADD COLUMN secret_hash VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE issued_api_keys ADD COLUMN token_kind INTEGER NOT NULL DEFAULT 0;
ALTER TABLE issued_api_keys ADD COLUMN policies JSON NOT NULL DEFAULT (CAST('[]' AS BLOB));
ALTER TABLE issued_api_keys ADD COLUMN creator_id VARCHAR(255);
ALTER TABLE issued_api_keys ADD COLUMN creator_name VARCHAR(255);
ALTER TABLE issued_api_keys ADD COLUMN creator_email VARCHAR(255);

CREATE UNIQUE INDEX idx_issued_api_keys_secret_hash
    ON issued_api_keys (nid, secret_hash) WHERE secret_hash <> '';

ALTER TABLE imported_api_keys ADD COLUMN token_kind INTEGER NOT NULL DEFAULT 0;
ALTER TABLE imported_api_keys ADD COLUMN policies JSON NOT NULL DEFAULT (CAST('[]' AS BLOB));
ALTER TABLE imported_api_keys ADD COLUMN creator_id VARCHAR(255);
ALTER TABLE imported_api_keys ADD COLUMN creator_name VARCHAR(255);
ALTER TABLE imported_api_keys ADD COLUMN creator_email VARCHAR(255);
