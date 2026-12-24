-- Narrowing truncates format-v2 checksums and SHA-512 imported key
-- IDs; only run after deleting rows written in the new format.
ALTER TABLE issued_api_keys ALTER COLUMN secret_hash TYPE VARCHAR(64);
ALTER TABLE imported_api_keys ALTER COLUMN key_id TYPE VARCHAR(64);
