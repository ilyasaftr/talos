---
title: Monitoring
---

Talos exposes Prometheus metrics, OpenTelemetry tracing, and health endpoints.

- [Prometheus metrics](metrics.md) — request counts, latencies, and pool sizes
- [OpenTelemetry tracing](tracing.md) — distributed request traces
- [Health checks](health-checks.md) — liveness and readiness probes

## Availability

All three are available in the OSS edition of this fork. `/metrics` is always served on the metrics
port. Tracing is off unless `tracing.enabled` is `true`.

| Feature                                                 | Available |
| ------------------------------------------------------- | --------- |
| In-process metric collection                            | Yes       |
| `/metrics` scrape endpoint (metrics port, default 4422) | Yes       |
| `/health/alive` and `/health/ready` (main port 4420)    | Yes       |
| `/health/alive` and `/health/ready` (metrics port 4422) | Yes       |
| OpenTelemetry trace export (`otlp` exporter, gRPC)      | Yes       |
