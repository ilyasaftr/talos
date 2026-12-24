---
title: Token format
---

Issued API tokens are prefixed and checksummed so leak scanners can recognize and validate them
offline:

```text
klawu_uat_<40 base62 chars><6 base62 checksum chars>   user token
klawu_oat_<40 base62 chars><6 base62 checksum chars>   organization account token
klawu_pat_<40 base62 chars><6 base62 checksum chars>   generic token
```

## Components

| Part     | Length   | Description                                                          |
| -------- | -------- | -------------------------------------------------------------------- |
| Prefix   | 9 chars  | Token kind: `klawu_uat`, `klawu_oat`, or `klawu_pat` (configurable)  |
| Body     | 40 chars | Base62, about 238 bits of entropy from a cryptographic random source |
| Checksum | 6 chars  | CRC-32 (IEEE) over `prefix_body`, base62-encoded to a fixed width    |

The checksum is publicly verifiable: anyone can recompute it to reject false positives without
calling Talos. It is not a security control. Talos stores only a keyed checksum of the full token —
HMAC-SHA-512 (format `v2:` plus the hex of the full 64-byte tag) under a key derived from
`secrets.hmac.current` — and looks that checksum up during verification, so knowing a public
`key_id` from an inventory API does not let anyone construct a valid token.

The retired `{prefix}_v1_{identifier}_{checksum}` format is rejected everywhere. There is no
compatibility parser; old tokens must be re-minted.

See [Token format reference](../reference/token-format.md) for the full specification, including the
secret-scanning registration details and the unauthenticated revocation endpoint.
