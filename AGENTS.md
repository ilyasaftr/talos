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


## Cryptography: CNSA-2.0-aligned, future-first standard fallback (2026-12-23)

Klawu is CNSA-2.0-aligned, never "CNSA 2.0 compliant". Full guidelines: klawu-ory `docs/cnsa-2.0-aligned.md`. Core rule: always offer/prefer the highest CNSA 2.0 algorithm first (ML-DSA-87, ML-KEM-1024, SHA-512) so Klawu already supports the future when platforms catch up; keep global-standard fallback (ES256/RS256, X25519MLKEM768, SHA-256 protocol hashes) where real users or third parties control their side; where only one choice is possible and Klawu controls both ends, always choose ML-DSA-87 / the CNSA algorithm with no fallback. Never a middle option (ML-DSA-44/65, ML-KEM-768) as future target where Klawu controls both ends; user-controlled authenticators use the descending passkey ladder below (Ilyasa, 2026-12-24). ML-DSA is signatures only, never encryption/hash/MAC.

- Signatures: ML-DSA-87 pure preferred. Klawu both-ends surfaces (ID tokens, DPoP, internal JWT/mTLS, Talos, audit/invoice, CLI device): ML-DSA-87 only. User/third-party surfaces: 87 first, standard fallback (passkey ladder ML-DSA-87 -> ML-DSA-65 -> ML-DSA-44 -> ES512 -> ES384 -> EdDSA -> ES256 -> RS256, COSE [-50, -49, -48, -36, -35, -8, -7, -257], algorithm recorded per credential, refresh stronger-only and never ES256 in refresh; social RS256 AAL1 + step-up, no Apple; Web Bot Auth ML-DSA-87 preferred, Ed25519 standard fallback only; ML-DSA-44/65 acceptance removed there (middle tier on a Klawu-controlled verification surface)).
- Key establishment: ML-KEM-1024 preferred internal (SecP384r1MLKEM1024 transitional); public edge X25519MLKEM768 hybrid fallback.
- Encryption/AEAD: AES-256-GCM. Hash/HMAC/KDF: SHA-512 default, SHA-384 where standard fixes it; SHA-256 only named protocol fallback. MAC HMAC-SHA-512 64-byte keys. Passwords PBKDF2-HMAC-SHA-512. TOTP HMAC-SHA-512.
- OAuth/DPoP hashes: draft S512 / jkt#S512 / ath#S512 preferred, internal-only clients; standard S256 fallback only if a real external client ever exists.
- Named exceptions: public edge TLS, WebAuthn rpIdHash, social IdPs, Restate Ed25519 pending upstream, Tailscale/OpenSSH/DNSSEC, historical ML-DSA-44 evidence verification, Go TLS 1.3 suite limits. Escalate instead of inventing exceptions.
- Dev phase: breaking changes on Klawu surfaces, no compat shims; dual-alg only as future-first standard fallback. Every crypto PR states suite line, fallback/exception touched, banned-token grep evidence for Klawu-controlled surfaces; discovery must match enforcement and preference order; check ML-DSA-87 header budgets (~6.6 KB JWS, ~10.1 KB DPoP proof).
