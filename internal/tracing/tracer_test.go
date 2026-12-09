package tracing_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace/noop"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"

	"github.com/ory/talos/internal/config"
	"github.com/ory/talos/internal/testutil"
	"github.com/ory/talos/internal/tracing"
)

// TestInitTracer_Disabled tests tracing when disabled in config
func TestInitTracer_Disabled(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	// Create provider with test defaults (tracing disabled by default)
	provider := testutil.NewTestProvider(t)

	tp, err := tracing.InitTracer(ctx, provider)
	require.NoError(t, err)
	assert.Nil(t, tp, "Tracer provider should be nil when tracing is disabled")
}

// TestInitTracer_Enabled installs the OTLP provider globally and propagates W3C
// trace context. It mutates OTel globals, so it must not run in parallel.
func TestInitTracer_Enabled(t *testing.T) {
	ctx := t.Context()
	provider := enabledTracingProvider(t, "otlp", "localhost:4317")

	tp, err := tracing.InitTracer(ctx, provider)
	require.NoError(t, err)
	require.NotNil(t, tp)
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(ctx))
		otel.SetTracerProvider(noop.NewTracerProvider())
	})

	assert.Same(t, tp, otel.GetTracerProvider(), "InitTracer must install the provider globally")
	assert.Contains(t, otel.GetTextMapPropagator().Fields(), "traceparent")
}

// TestInitTracer_ExportsSpansOverOTLPGRPC sends a span through the real OTLP/gRPC
// exporter to an in-process collector. It mutates OTel globals, so it must not run in parallel.
func TestInitTracer_ExportsSpansOverOTLPGRPC(t *testing.T) {
	ctx := t.Context()
	lis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	collector := &fakeTraceCollector{spans: make(chan string, 16)}
	srv := grpc.NewServer()
	coltracepb.RegisterTraceServiceServer(srv, collector)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	provider := enabledTracingProvider(t, "otlp", lis.Addr().String())
	require.NoError(t, provider.Set(ctx, config.KeyTracingSampleRate, 1.0))

	tp, err := tracing.InitTracer(ctx, provider)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tp.Shutdown(context.WithoutCancel(ctx))
		otel.SetTracerProvider(noop.NewTracerProvider())
	})

	_, span := otel.Tracer("talos-test").Start(ctx, "talos.test.export")
	span.End()
	require.NoError(t, tp.ForceFlush(ctx))

	select {
	case name := <-collector.spans:
		assert.Equal(t, "talos.test.export", name)
	case <-time.After(10 * time.Second):
		t.Fatal("collector did not receive the exported span")
	}
}

// fakeTraceCollector is an OTLP/gRPC trace receiver that reports exported span names.
type fakeTraceCollector struct {
	coltracepb.UnimplementedTraceServiceServer

	spans chan string
}

func (c *fakeTraceCollector) Export(_ context.Context, req *coltracepb.ExportTraceServiceRequest) (*coltracepb.ExportTraceServiceResponse, error) {
	for _, rs := range req.GetResourceSpans() {
		for _, ss := range rs.GetScopeSpans() {
			for _, s := range ss.GetSpans() {
				c.spans <- s.GetName()
			}
		}
	}
	return &coltracepb.ExportTraceServiceResponse{}, nil
}

func TestInitTracer_Validation(t *testing.T) {
	t.Parallel()

	t.Run("unset exporter fails startup", func(t *testing.T) {
		t.Parallel()
		provider := enabledTracingProvider(t, "", "localhost:4317")

		tp, err := tracing.InitTracer(t.Context(), provider)
		require.ErrorContains(t, err, "unsupported exporter type:")
		assert.Nil(t, tp)
	})

	t.Run("missing endpoint fails startup", func(t *testing.T) {
		t.Parallel()
		provider := enabledTracingProvider(t, "otlp", "")

		tp, err := tracing.InitTracer(t.Context(), provider)
		require.ErrorContains(t, err, "tracing.endpoint is required")
		assert.Nil(t, tp)
	})
}

// enabledTracingProvider returns a provider with tracing enabled. An empty exporter
// leaves tracing.exporter unset, since the schema enum rejects any value but otlp.
func enabledTracingProvider(t *testing.T, exporter, endpoint string) *config.Provider {
	t.Helper()
	ctx := t.Context()
	provider := testutil.NewTestProvider(t)
	require.NoError(t, provider.Set(ctx, config.KeyTracingEnabled, true))
	if exporter != "" {
		require.NoError(t, provider.Set(ctx, config.KeyTracingExporter, exporter))
	}
	require.NoError(t, provider.Set(ctx, config.KeyTracingEndpoint, endpoint))
	return provider
}
