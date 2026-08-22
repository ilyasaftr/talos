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
| Multi-tenancy / edge nodes              | ❌                | ❌                     |

Route-level API limits (e.g. list tickets) still belong in your gateway/app — Talos RL only runs on
**Verify**.

## Layout

| Path                                                        | Purpose                                           |
| ----------------------------------------------------------- | ------------------------------------------------- |
| `internal/persistence/postgres/`                            | Postgres driver (`NewDriver`)                     |
| `internal/persistence/migrations/postgres/`                 | Postgres SQL migrations                           |
| `internal/persistence/sqlc/queries_pg.sql` + `generatedpg/` | sqlc Postgres queries                             |
| `commercial/registry/factories_oss.go`                      | Registers `postgres` / `postgresql` DSN factories |
| `docker-compose.postgres.yaml`                              | Self-contained local stack                        |
| `deployments/docker/config/config.postgres.example.yaml`    | Example config (dev secrets)                      |
| `.github/workflows/docker-publish-klawu.yml`                | Multi-arch GHCR publish                           |

## Local boot

```bash
docker compose -f docker-compose.postgres.yaml up --build -d
curl -sf http://localhost:4422/health/alive
```

Image (after CI on `klawu`):

```text
ghcr.io/ilyasaftr/talos:latest
```

## Rebase vs upstream

1. Fetch upstream tag/commit you want to pin.
2. Merge/rebase; prefer upstream outside `persistence/postgres` and Klawu packaging.
3. `cd internal/persistence/sqlc && sqlc generate`
4. `go build ./` and smoke compose.

## Rate limiting note

OSS Talos stores optional rate-limit **metadata** on keys but does **not** enforce quotas
(`NoopLimiter`). Enforce RPS/quotas in your API gateway or application.
