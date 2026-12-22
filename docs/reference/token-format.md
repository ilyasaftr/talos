---
title: Token format reference
---

## Issued token format

```text
klawu_uat_<body><checksum>   user token
klawu_oat_<body><checksum>   organization account token
klawu_pat_<body><checksum>   generic token
```

- `body`: 40 base62 characters (`0-9A-Za-z`), about 238 bits of entropy.
- `checksum`: 6 base62 characters encoding CRC-32 (IEEE) of the ASCII string `prefix_body`,
  most-significant digit first, zero-padded with the base62 alphabet
  `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz`.
- Full match regex: `klawu_(uat|oat|pat)_[0-9A-Za-z]{46}`.
- Prefixes are configurable (`credentials.api_keys.prefix.user`, `.account`, `.current`) but must
  keep the `klawu_*` shape in Klawu deployments so scanners can match them.

Talos persists only `SHA-256(full token)` as hex. Verification parses the token, validates the
checksum and prefix, then looks up the hash. A checksum-invalid token, a malformed `klawu_*` token,
and any retired `{prefix}_v1_...` token are rejected with `invalid_api_key_format` and never fall
through to the imported-key path. Importing a token with the issued shape (or the retired shape) is
rejected as a format conflict.

## TTL and never-expire

- Default TTL is 90 days (`2160h`) when a mint request omits `ttl`. Never-expire is never a default.
- Never-expire requires an explicit `ttl: 0s` plus `never_expire_acknowledged: true`, and is still
  subject to ceilings: `credentials.api_keys.allow_never_expire` (admin ceiling) and the request
  ceiling's `allow_never_expire` when a ceiling is present.
- Finite TTLs are capped by `credentials.api_keys.max_ttl`.
- Expiry is editable: rotate with a `ttl` to set `now + ttl` (absent `ttl` inherits the absolute
  expiry), or update `expire_time` via the update mask. Clearing `expire_time` is never-expire and
  needs the same acknowledgement.
- `expiring_soon` is true when an active key expires within 14 days.

## Permission policies and ceilings

Permissions are bound to organizations as policy blocks, never flattened:

```json
{
  "policies": [
    { "permissions": ["com.klawu.billing.read"], "organization_ids": ["org-a"] },
    {
      "permissions": ["com.klawu.billing.write"],
      "organization_ids": ["org-b"],
      "resource_kind": "service",
      "service_ids": ["svc-1"]
    }
  ]
}
```

Verify responses and derived tokens (the `pol` claim) carry these pairs. The flat `scopes` union is
for display only; authorize on the pairs. Legacy scope ids (`com.klawu.api.*`,
`marketplace.invoke:<slug>`) are rejected; a slug is a resource binding via
`service_ids`/`resource_kind`, never part of the permission id.

Mint, update, and import enforce the caller-supplied `ceiling` when present. Rotate requires a
ceiling for permissioned keys and re-checks it, so a demoted creator cannot roll permissions they no
longer hold. Rotation also cannot expand beyond the old key.

## Organization inventory

Org admins list and revoke every key bound to an organization (account tokens it owns plus member
user tokens whose policies name it):

- `GET /v2alpha1/admin/organizations/{organization_id}/issuedApiKeys`
- `POST /v2alpha1/admin/organizations/{organization_id}/issuedApiKeys/{key_id}:revoke`

A key bound to a different organization is reported as not found. Key responses carry `token_kind`,
`policies`, `creator_id`, `creator_name`, `creator_email`, `display_prefix`, and `expiring_soon`.

## Unauthenticated revocation (secret scanning)

`POST /v2alpha1/apiKeys:selfRevoke` with body `{"credential": "<token>"}` revokes the presented
token itself; possession is the proof. It is rate-limited per client IP (30/minute) and per
credential (5/minute), and it is not an oracle: valid, already-revoked, expired, malformed,
legacy-format, and unknown credentials all return the same empty success response. Only rate
limiting (429) and internal failures (503) error.

## GitHub secret-scanning partner registration (prepared, not submitted)

Registration material for the GitHub secret scanning partner program:

- Provider: Klawu (Talos)
- Token pattern: `klawu_(uat|oat|pat)_[0-9A-Za-z]{46}`
- Checksum validation: CRC-32 (IEEE) over `prefix_body`, base62-encoded to 6 characters with
  alphabet `0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz`, compared against the
  last 6 characters. Candidates failing the checksum are false positives and must not be reported.
- Revocation endpoint: `POST /v2alpha1/apiKeys:selfRevoke` (see above). The endpoint is
  unauthenticated, rate-limited, and oracle-free, so scanners can safely submit found tokens.
- Expected response: empty JSON object with HTTP 200 for every credential, including unknown ones;
  429 when rate-limited; 503 on internal failure.

This document is the prepared registration packet. Nothing has been submitted externally.

## Error contract

Admin and public APIs return herodot errors (`id`, `code`, `status`, `message`, `reason`); see
[Error codes](./error-codes.md). Verify responses always return HTTP 200 with `is_valid` plus a
stable `error_code` enum (`VERIFICATION_ERROR_INVALID_FORMAT`, `..._NOT_FOUND`, `..._REVOKED`,
`..._EXPIRED`, `..._SIGNATURE_INVALID`, `..._IP_NOT_ALLOWED`, `..._RATE_LIMITED`, `..._INTERNAL`)
and `error_message`. Per-credential rate limiting is enforced from the key's `rate_limit_policy` on
verify; a limited key returns `is_valid: false` with `VERIFICATION_ERROR_RATE_LIMITED` and
`rate_limit_remaining`/`rate_limit_reset_time`.

## Cache invalidation and last-used bounds

- Revocation/update/rotate/delete evict the verification cache entry immediately on a shared Redis
  cache and on the local replica for the in-memory cache. Other replicas with in-memory caches may
  serve the stale entry for at most `cache.ttl` (dev: 5 minutes). Issued keys are cached under their
  secret hash, imported keys under their key id.
- `last_used_time` refreshes at most once per hour per key on successful verification (including
  cache hits), plus one async flush interval (default 5 seconds). It is accurate to roughly one hour
  and never ahead of the last successful verification.
