-- Migration v3 test fixtures (SQLite dialect)
-- {{.NID}} is replaced at test time with the actual network ID.
--
-- Migration 000003 widens secret_hash for the format-v2 HMAC-SHA-512
-- stored checksum. Existing rows keep their old values and never match
-- a v2 lookup, so keys are reissued; these updates simulate reissued
-- rows carrying v2 checksums in the widened column.

UPDATE issued_api_keys
SET secret_hash = 'v2:' || printf('%.*c', 128, 'a')
WHERE nid = '{{.NID}}' AND key_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';

UPDATE issued_api_keys
SET secret_hash = 'v2:' || printf('%.*c', 128, 'b')
WHERE nid = '{{.NID}}' AND key_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';

UPDATE issued_api_keys
SET secret_hash = 'v2:' || printf('%.*c', 128, 'c')
WHERE nid = '{{.NID}}' AND key_id = 'cccccccc-cccc-cccc-cccc-cccccccccccc';
