-- CNSA-2.0-aligned storage: issued keys store a format-v2
-- HMAC-SHA-512 checksum ("v2:" + 128 hex chars) and imported keys are
-- identified by full SHA-512 (128 hex chars). SQLite VARCHAR(n) does
-- not enforce length (type affinity only), so no table rebuild is
-- needed; this migration records the format change. Existing rows
-- never match a v2 lookup; reissue keys after upgrading.
SELECT 1;
