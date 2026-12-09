package tracing

import (
	"context"

	"github.com/cockroachdb/errors"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.27.0"

	"github.com/ory/talos/internal/config"
)

// InitTracer installs the global OpenTelemetry tracer provider described by the
// tracing config block and returns it so the caller can shut it down. It returns
// (nil, nil) when tracing is disabled, leaving the global no-op provider in place.
func InitTracer(ctx context.Context, provider config.ProviderInterface) (*sdktrace.TracerProvider, error) {
	if !provider.Bool(ctx, config.KeyTracingEnabled) {
		return nil, nil
	}

	if exporter := provider.String(ctx, config.KeyTracingExporter); exporter != "otlp" {
		return nil, errors.Errorf("unsupported exporter type: %s (only 'otlp' is supported)", exporter)
	}
	endpoint := provider.String(ctx, config.KeyTracingEndpoint)
	if endpoint == "" {
		return nil, errors.Errorf("%s is required when tracing is enabled", config.KeyTracingEndpoint)
	}

	// Plaintext by design, as documented: the collector is reached over a
	// localhost sidecar or a private network that terminates TLS.
	exp, err := otlptracegrpc.New(ctx, otlptracegrpc.WithEndpoint(endpoint), otlptracegrpc.WithInsecure())
	if err != nil {
		return nil, errors.Wrap(err, "create OTLP trace exporter")
	}

	tp := newTracerProvider(ctx, provider, exp)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	return tp, nil
}

// newTracerProvider builds a tracer provider that batches spans to exporter with
// the resource and sampling settings from the tracing config block.
func newTracerProvider(ctx context.Context, provider config.ProviderInterface, exporter sdktrace.SpanExporter) *sdktrace.TracerProvider {
	res := resource.NewWithAttributes(
		semconv.SchemaURL,
		semconv.ServiceName(provider.String(ctx, config.KeyTracingServiceName)),
		semconv.ServiceVersion(provider.String(ctx, config.KeyTracingServiceVersion)),
		attribute.String("environment", provider.String(ctx, config.KeyTracingEnvironment)),
	)
	sampler := sdktrace.ParentBased(sdktrace.TraceIDRatioBased(provider.Float64(ctx, config.KeyTracingSampleRate)))

	return sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sampler),
	)
}
