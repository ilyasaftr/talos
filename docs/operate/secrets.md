---
title: Secret management
---

Ory Talos uses a single configured secret family, `secrets.hmac.*`. The HMAC secret keys the
issued-key stored checksum (HMAC-SHA-512, format v2) and seeds the pagination cursor encryption key.
Required for issuing and verifying keys. If `secrets.hmac.current` is unset, the first issue or
verify request fails with `project has no HMAC key configured`.

Each secret needs at least 64 bytes. Generate one from 64 random bytes.

## Configuration

```yaml
secrets:
  hmac:
    current: "use-a-random-64-char-hmac-secret-for-api-key-checksum-validation"
    retired:
      - value: "previous-hmac-secret-rotated-out-on-2026-03-01-padded-to-64chars-"
        expires_at: "2026-06-01T00:00:00Z"
```

`secrets.hmac.current` is the only required secret. Talos derives the checksum key and the
pagination cursor encryption key from it with HKDF-SHA-512, so you don't configure those separately.

Each retired entry is an object with a required `value` and an optional `expires_at` RFC 3339 UTC
timestamp. Once `expires_at` passes, Talos drops the entry and no longer accepts signatures made
with it. Omit `expires_at` to keep the entry valid indefinitely (the previous behavior). Set an
expiry to make a forgotten retired secret age out on its own.

## Secret types

| Secret                 | Purpose                                                                         | Required           |
| ---------------------- | ------------------------------------------------------------------------------- | ------------------ |
| `secrets.hmac.current` | Issued-key checksum HMAC-SHA-512, pagination cursor key                         | Yes (min 64 bytes) |
| `secrets.hmac.retired` | Older HMAC secrets accepted during verification only, each with optional expiry | No                 |

## Pagination-token secret

The list endpoints (`AdminListIssuedApiKeys` and `AdminListImportedApiKeys`) return an opaque
`next_page_token` that encrypts the cursor (last item ID and network ID) with AES-256-GCM. Talos
derives the 32-byte encryption key from `secrets.hmac.current` with HKDF-SHA-512:

```text
pagination_cursor_key = HKDF-SHA-512(secrets.hmac.current, "talos/pagination/v2/cursor-key")
```

The fixed domain string `talos/pagination/v2/cursor-key` keeps the cursor key independent from the
checksum use of the same secret.

Page tokens are network-scoped: a token issued under network A returns `page token network mismatch`
if replayed against network B.

Rotating `secrets.hmac.current` invalidates outstanding page tokens unless the previous secret
remains in `secrets.hmac.retired`. Verification re-derives the cursor key from each retired secret,
so keep the previous secret in `retired` for at least the longest paging session you expect
(typically a few minutes).

## Secret rotation

1. Move the existing `current` value into the `retired` list as a `{ value, expires_at }` entry.
2. Set a new `current` value generated with a cryptographically secure RNG.
3. Either restart Ory Talos or wait for config hot-reload to pick up the change.

Apply both changes (`current` and `retired`) in **one** atomic config reload — write a single
updated YAML file or update both env-vars together. Splitting the rotation across two reloads risks
a window where signatures issued under the previous `current` no longer verify because the value got
replaced without yet being added to `retired`.

```yaml
secrets:
  hmac:
    current: "newly-rotated-hmac-secret-padded-to-64-random-chars---------padding-to-the-64-character-minimum-0123456789"
    retired:
      - value: "previous-hmac-secret-still-trusted-during-verification-padded---padding-to-the-64-character-minimum-0123456789"
        expires_at: "2026-06-01T00:00:00Z"
```

During verification, Ory Talos tries `current` first, then each unexpired entry in `retired` in
order. Talos always issues new keys with `current`. Set `expires_at` to at least the longest
lifetime of any credential still signed with the retired secret, so no valid token is rejected
early.

## Generating secrets

```shell
openssl rand -base64 64 | tr -d '\n'
```

This emits an 88-character base64 value from 64 random bytes, above the 64-byte minimum.

## Environment variables

```shell
export SECRETS_HMAC_CURRENT="64-char-hmac-secret-required-for-key-operations-padding-to-the-64-character-minimum-0123456789"
export SECRETS_HMAC_RETIRED='[{"value":"previous-hmac-secret-1-padding-to-the-64-character-minimum-0123456789"},{"value":"previous-hmac-secret-2-padding-to-the-64-character-minimum-0123456789","expires_at":"2026-06-01T00:00:00Z"}]'
```

`secrets.hmac.retired` is an array of `{ value, expires_at }` objects, so set it from an environment
variable as a JSON array.

Inject these from a secrets manager (HashiCorp Vault, AWS Secrets Manager, GCP Secret Manager, or
Kubernetes `Secret`). Never check secrets into version control. See the
[Configuration reference](../reference/config.md) for the complete env-var mapping rules
(precedence, underscore-to-dot conversion, and list parsing).
