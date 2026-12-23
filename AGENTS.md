# AGENTS.md — ilyasaftr/talos (`klawu` branch)

Apache 2.0 fork of [ory/talos](https://github.com/ory/talos). This branch adds an **OSS PostgreSQL
`Persister`** so you can run Talos against Postgres **without** Ory Enterprise License /
`-tags commercial`.

## Rules

- **Do not** enable `-tags commercial` or copy proprietary OEL sources.
- Keep divergence minimal: prefer changes under `internal/persistence/postgres/`, migrations, sqlc
  `generatedpg/`, and factory wiring.
- Module path stays `github.com/ory/talos` for upstream rebase compatibility.
- Token prefix, issuer, and HMAC secrets are **config**, not hard-coded product brands.
- `actor_id` and scopes are **opaque strings** to Talos. Callers define conventions (e.g.
  `user:<id>`, `org:<id>`).
- Admin API is sensitive — do not publish it on a public edge without authentication.

## What this branch adds vs upstream OSS

| Area                                    | Upstream OSS      | This branch            |
| --------------------------------------- | ----------------- | ---------------------- |
| SQLite store                            | ✅                | ✅                     |
| PostgreSQL store                        | ❌ (commercial)   | ✅ OSS                 |
| Verification cache (`memory` / `redis`) | ❌ (license gate) | ✅ OSS                 |
| Rate-limit **enforcement** on Verify    | ❌ no-op          | ✅ memory / redis GCRA |
| Prometheus `/metrics` (metrics port)    | ❌ (commercial)   | ✅ OSS                 |
| OpenTelemetry tracing (OTLP gRPC)       | ❌ (commercial)   | ✅ OSS                 |
| Admin mTLS peer auth (`serve.http.tls`) | ❌                | ✅ OSS                 |
| Multi-tenancy / edge nodes              | ❌                | ❌                     |

Route-level API limits (e.g. list tickets) still belong in your gateway/app — Talos RL only runs on
**Verify**.

## Layout

| Path                                                        | Purpose                                            |
| ----------------------------------------------------------- | -------------------------------------------------- |
| `internal/persistence/postgres/`                            | Postgres driver (`NewDriver`)                      |
| `internal/persistence/migrations/postgres/`                 | Postgres SQL migrations                            |
| `internal/persistence/sqlc/queries_pg.sql` + `generatedpg/` | sqlc Postgres queries                              |
| `commercial/registry/factories_oss.go`                      | Registers `postgres` / `postgresql` DSN factories  |
| `internal/metrics/`                                         | Prometheus collectors (domain, HTTP, rate limit)   |
| `internal/tracing/provider.go`                              | OTLP/gRPC tracer provider from the `tracing` block |
| `docker-compose.postgres.yaml`                              | Self-contained local stack                         |
| `deployments/docker/config/config.postgres.example.yaml`    | Example config (dev secrets)                       |
| `.github/workflows/docker-publish-klawu.yml`                | Multi-arch GHCR publish                            |

## Local boot

```bash
docker compose -f docker-compose.postgres.yaml up --build -d
curl -sf http://localhost:4422/health/alive
```

Image (after CI on `klawu`):

```text
ghcr.io/ilyasaftr/talos:latest
```

### Replicas (Klawu stack)

`docker-compose.klawu.yaml` can run more than one instance:

```bash
docker compose -f docker-compose.klawu.yaml up -d --scale talos=2
```

Safe because Talos keeps no meaningful local state — the verification cache and rate limiter are
backed by the shared Redis, and data lives in Postgres, so replicas share one view. Callers reach it
through the `talos` network alias, which Docker resolves round-robin, so nothing on the caller side
changes.

This is why that service has no `container_name` and uses host port _ranges_: both a fixed name and
a fixed port make a second replica fail to start. Replica 1 still lands on the documented 4420/4422.
Host publishing is a local convenience capped at two replicas; delete the `ports:` block to go
higher.

Note the DNS round-robin is per-lookup, so a long-lived client that pools connections may pin to one
replica. It spreads new clients and survives one instance dying; it is not a substitute for a real
load balancer in production.

Metrics (4422) bind only to `127.0.0.1` and the docker0 gateway `172.17.0.1`, so Prometheus
containers reach them via `host.docker.internal` while the public interfaces refuse the connection.
Keep that binding when editing the ports block.

## Rebase vs upstream

1. Fetch upstream tag/commit you want to pin.
2. Merge/rebase; prefer upstream outside `persistence/postgres` and Klawu packaging.
3. `cd internal/persistence/sqlc && sqlc generate`
4. `go build ./` and smoke compose.

## Rate limiting note

Verify enforces the key's rate-limit policy with the `memory` or `redis` backend
(`rate_limit.backend`). The `noop` backend stores policy metadata only. Route-level limits (for
example list endpoints) still belong in your gateway or application.

## Metrics and tracing

- `/metrics` is served on the metrics port (`serve.metrics`, default 4422) alongside `/health/*`.
  Route labels are templates, never raw paths or IDs. Keep it that way when adding metrics. Scrapers
  negotiating `Accept: application/openmetrics-text` get the OpenMetrics exposition (with trace
  exemplars on the HTTP request counter/duration histogram under sampled traces); other scrapers
  keep the classic text format.
- `talos_db_query_duration_seconds{operation}` is the per-query latency histogram. `operation` is
  the sqlc query name (or `other`), never raw SQL or arguments. It is recorded for PostgreSQL only.
- Tracing is off by default. `tracing.enabled: true` requires `tracing.exporter: otlp` and
  `tracing.endpoint` (OTLP/gRPC, plaintext). Invalid tracing config fails startup.


## Cryptography: CNSA-2.0-aligned profile (2026-12-23)

Klawu is CNSA-2.0-aligned, never "CNSA 2.0 compliant" (compliance requires FIPS 140-3 validated modules, NIAP validation, and an authorizing official). Full guidelines: klawu-ory `docs/cnsa-2.0-aligned.md`. ML-DSA is signatures only, never encryption/hash/MAC; maximalist means every primitive is the CNSA algorithm for its job.

- Signatures: ML-DSA-87 pure only. Banned: ML-DSA-44/65 signing, ECDSA, RSA, Ed25519, HashML-DSA.
- Key establishment (internal): ML-KEM-1024 (SecP384r1MLKEM1024 transitional where pure unavailable). Banned internal X25519MLKEM768/X25519/ECDH.
- Encryption/AEAD: AES-256-GCM only. Banned ChaCha/XChaCha/secretbox/AES-128.
- Hash/HMAC/HKDF/KDF: SHA-512 default, SHA-384 where a standard fixes it. Banned SHA-256/SHA-512/256 outside named protocol exceptions.
- MAC: HMAC-SHA-512, 64-byte keys, full tags. Passwords: PBKDF2-HMAC-SHA-512. TOTP: HMAC-SHA-512 only.
- Passkeys: ML-DSA-87 (COSE -50) only; native authenticators wait. OAuth/DPoP hashes: draft S512 / jkt#S512 / ath#S512, internal-only clients.
- Named exceptions only: public edge TLS, WebAuthn rpIdHash, social IdP RS256 (AAL1 + step-up, no Apple), Restate Ed25519 pending upstream, Tailscale/OpenSSH/DNSSEC upstream limits, historical ML-DSA-44 evidence verification, Go TLS 1.3 suite limits. Anything else is a bug; escalate instead of inventing exceptions.
- Dev phase: breaking changes, no dual-algorithm windows or compat shims. Every crypto PR states suite line, exception touched, and banned-token grep evidence (`ML-DSA-44`, `sha256`, `xchacha`, `secretbox`, `bcrypt`, `argon2`, `Ed25519`, `ES256`, `RS256`, `md5`); discovery/metadata must match enforcement; check ML-DSA-87 header size budgets (~6.6 KB JWS, ~10.1 KB DPoP proof).
