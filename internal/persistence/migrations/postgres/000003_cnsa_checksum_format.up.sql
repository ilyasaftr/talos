-- CNSA-2.0-aligned storage: issued keys store a format-v2
-- HMAC-SHA-512 checksum ("v2:" + 128 hex chars) instead of a SHA-256
-- hash, and imported keys are identified by full SHA-512 (128 hex
-- chars) instead of SHA-512/256. Existing rows keep their old values
-- and simply never match a v2 lookup; reissue keys after upgrading
-- (dev phase, no compatibility shim).
ALTER TABLE issued_api_keys ALTER COLUMN secret_hash TYPE VARCHAR(160);
ALTER TABLE imported_api_keys ALTER COLUMN key_id TYPE VARCHAR(128);
