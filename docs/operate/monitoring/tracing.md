---
title: OpenTelemetry tracing
---

Ory Talos emits distributed traces through OpenTelemetry in the OSS edition of this fork. Tracing is
disabled by default. When it is enabled, Talos exports spans over OTLP/gRPC to a collector.

## Configuration

The `tracing` block is immutable: Talos builds the tracer at startup, so changes take effect only
after a server restart. Defaults are shown in the comments below.

```yaml
tracing:
  enabled: true # Default: false.
  service_name: "talos" # Default: talos. Reported as `service.name`.
  service_version: "1.0.0" # Default: 0.0.0. Reported as `service.version`.
  environment: "production" # Default: development. Reported as the `environment` attribute.
  exporter: "otlp" # Only `otlp` is supported.
  endpoint: "otel-collector:4317" # Required when enabled. OTLP/gRPC host:port.
  sample_rate: 0.01 # Default: 0.001 (0.1%). Range: 0.0 to 1.0.
```

If `tracing.enabled` is `true` and the exporter or endpoint is missing or invalid, Talos fails to
start instead of silently dropping traces.

## Exporter

OTLP over gRPC is the only supported exporter. The schema accepts only `otlp` for
`tracing.exporter`.

| Exporter | Protocol                          |
| -------- | --------------------------------- |
| `otlp`   | OpenTelemetry Protocol over gRPC. |

### Transport security

The OTLP gRPC client connects with `insecure` credentials, so traffic to the collector is
**plaintext**. Don't send traces over an untrusted network. Pick one of these options:

- Run a sidecar OpenTelemetry Collector on `localhost` that terminates TLS toward the central
  collector.
- Front the central collector with a load balancer that terminates mTLS in your service mesh.

Talos has no `tracing.tls` configuration block today. Rely on transport-layer controls instead.

## Environment variables

```shell
export TRACING_ENABLED=true
export TRACING_EXPORTER=otlp
export TRACING_ENDPOINT=otel-collector:4317
export TRACING_SAMPLE_RATE=0.01
```

The default `sample_rate` is `0.001` (0.1%). For a new deployment, set `0.1` (10%) or `1.0` (100%)
until you have an SLO baseline, then lower it to control collector cost. Sampling is parent-based:
requests that arrive with a sampled `traceparent` header are always recorded.

## Traced operations

Talos traces HTTP request handling, database queries, HMAC operations, cache lookups, rate-limit
checks, and key verification paths. Spans carry relevant key identifiers, and a `nid` attribute
holds the Network ID for multi-tenant deployments. The `nid` attribute is omitted when the Network
ID is unset (single-tenant mode). Cache spans record whether the lookup hit, never the cached value.

Span names follow the `package.FunctionName` convention (for example `persistence.CreateAPIKey`).
Span names never contain dynamic values such as key IDs; those are recorded as attributes instead.

Trace context is propagated with the W3C `traceparent` and `baggage` headers.

## Trace and log correlation

When a log line carries the request context and that context holds an active span, Talos adds an
`otel` group with `trace_id` and `span_id` fields. HTTP request logs include this group
automatically. Filter by `otel.trace_id` in your log backend to line up the request's logs with the
trace in your APM.
