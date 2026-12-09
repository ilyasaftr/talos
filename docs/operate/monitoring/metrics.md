---
title: Prometheus metrics
description: Scrape Ory Talos Prometheus metrics from the /metrics endpoint on the metrics server.
---

Ory Talos exposes Prometheus metrics in the OSS edition of this fork. The metrics server serves
`/metrics` with Go runtime, process, HTTP, API key, cache, rate-limit, and database pool metrics.

## Endpoint

Scrape metrics from `/metrics` on the metrics server:

```text
GET http://localhost:4422/metrics
```

The metrics server listens on the metrics port (default `4422`), separate from the main HTTP port
(default `4420`). It also serves `/health/alive` and `/health/ready`.

Keep the metrics port off public interfaces. The klawu Docker Compose stack publishes it only on
`127.0.0.1` and the docker0 gateway `172.17.0.1`. Containers reach it via `host.docker.internal`,
and other host addresses refuse the connection.

## HTTP metrics

| Metric                          | Type      | Labels                       | Description           |
| ------------------------------- | --------- | ---------------------------- | --------------------- |
| `http_requests_total`           | Counter   | `method`, `code`, `endpoint` | Total HTTP requests   |
| `http_request_duration_seconds` | Histogram | `method`, `code`, `endpoint` | Request latency       |
| `http_request_size_bytes`       | Histogram | `method`, `code`             | Request payload size  |
| `http_response_size_bytes`      | Histogram | `method`, `code`             | Response payload size |
| `http_requests_in_flight`       | Gauge     | --                           | Concurrent requests   |

### Labels

| Label      | Description                                                          | Used by                                                |
| ---------- | -------------------------------------------------------------------- | ------------------------------------------------------ |
| `method`   | HTTP method (lowercase)                                              | All except `http_requests_in_flight`                   |
| `code`     | HTTP status code                                                     | All except `http_requests_in_flight`                   |
| `endpoint` | Route template, for example `/v2alpha1/admin/issuedApiKeys/{key_id}` | `http_requests_total`, `http_request_duration_seconds` |

Requests that no route matched are labelled `endpoint="unmatched"`. Raw request paths never become
label values, so client-supplied IDs cannot inflate cardinality.

## Talos metrics

| Metric                                      | Type      | Labels                         | Description                                            |
| ------------------------------------------- | --------- | ------------------------------ | ------------------------------------------------------ |
| `talos_keys_created_total`                  | Counter   | --                             | API keys issued, including rotations and batch imports |
| `talos_keys_rotated_total`                  | Counter   | --                             | API keys rotated                                       |
| `talos_keys_revoked_total`                  | Counter   | `reason`                       | API keys revoked, by reason (for example `rotation`)   |
| `talos_tokens_minted_total`                 | Counter   | --                             | Derived tokens (JWT or macaroon) minted                |
| `talos_verifications_total`                 | Counter   | `type`, `result`               | Verification attempts by credential type and outcome   |
| `talos_verification_duration_seconds`       | Histogram | `type`, `cache_hit`            | Verification latency                                   |
| `talos_cache_hits_total`                    | Counter   | --                             | Verification cache hits                                |
| `talos_cache_misses_total`                  | Counter   | --                             | Verification cache misses                              |
| `talos_cache_errors_total`                  | Counter   | `operation`                    | Cache read and write errors                            |
| `talos_ratelimit_decisions_total`           | Counter   | `result` (`allowed`, `denied`) | Enforced rate-limit decisions on Verify                |
| `talos_batch_import_requests_total`         | Counter   | --                             | Batch import requests                                  |
| `talos_batch_import_key_count`              | Histogram | --                             | Keys per batch import request                          |
| `talos_batch_import_keys_succeeded_total`   | Counter   | --                             | Keys imported successfully in batches                  |
| `talos_batch_import_keys_failed_total`      | Counter   | `error_code`                   | Keys that failed import in batches, by error code      |
| `talos_batch_import_partial_failures_total` | Counter   | --                             | Batch requests with mixed success and failure          |
| `talos_keyservice_load_total`               | Counter   | `result`                       | Signing key load attempts                              |
| `talos_keyservice_load_duration_seconds`    | Histogram | --                             | Signing key load latency                               |
| `talos_keyservice_keys_loaded`              | Gauge     | --                             | Signing keys loaded in the last successful fetch       |

Metrics labelled by `type` use the credential kind (for example `talos`, `imported`, `jwt`,
`macaroon`). Labels never carry key IDs, actor IDs, or tenant IDs.

## Database metrics

`talos_db_query_duration_seconds` is a histogram of query latency with one label, `operation`. That
label is the sqlc query name, such as `GetIssuedAPIKey`, or `other` for statements sqlc did not
generate. Raw SQL, arguments, and IDs never become labels. The histogram covers PostgreSQL only.
SQLite is not instrumented.

The database pool exports `database/sql` statistics under the `talos_db_` prefix:
`talos_db_max_open_connections`, `talos_db_open_connections`, `talos_db_in_use_connections`,
`talos_db_idle_connections`, `talos_db_wait_count_total`, `talos_db_wait_duration_seconds_total`,
`talos_db_max_idle_closed_total`, `talos_db_max_idle_time_closed_total`, and
`talos_db_max_lifetime_closed_total`. Per-query timing is available as trace spans, see
[OpenTelemetry tracing](tracing.md).

## Runtime metrics

The default registry includes the standard Go runtime (`go_*`) and process (`process_*`) collectors.

## Configuration

The metrics server address is read from `serve.metrics`. Both fields are immutable: changing them
requires a server restart.

```yaml
serve:
  metrics:
    host: "0.0.0.0"
    port: 4422
```

## Example queries

- Request rate: `rate(http_requests_total[5m])`
- P99 latency: `histogram_quantile(0.99, rate(http_request_duration_seconds_bucket[5m]))`
- Error rate: `rate(http_requests_total{code=~"5.."}[5m])`
- Verification denial ratio:
  `sum(rate(talos_ratelimit_decisions_total{result="denied"}[5m])) / sum(rate(talos_ratelimit_decisions_total[5m]))`
- Cache hit ratio:
  `rate(talos_cache_hits_total[5m]) / (rate(talos_cache_hits_total[5m]) + rate(talos_cache_misses_total[5m]))`
