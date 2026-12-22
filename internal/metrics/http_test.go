package metrics

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
)

func TestHTTPMiddleware(t *testing.T) {
	t.Parallel()

	t.Run("labels requests by route template, never by raw path", func(t *testing.T) {
		t.Parallel()
		m := newTestMetrics(t)
		handler := m.HTTP.Middleware(WithRoute("/v2alpha1/admin/issuedApiKeys/{key_id}",
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })))

		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/v2alpha1/admin/issuedApiKeys/key_secret42", nil))

		assert.Equal(t, 1.0, testutil.ToFloat64(m.HTTP.requests.WithLabelValues("get", "404", "/v2alpha1/admin/issuedApiKeys/{key_id}")))
		assert.Equal(t, 1, testutil.CollectAndCount(m.HTTP.requests), "one series per route, method and status")
	})

	t.Run("requests no route claimed are labelled unmatched", func(t *testing.T) {
		t.Parallel()
		m := newTestMetrics(t)
		handler := m.HTTP.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))

		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/scanner/probe/123", nil))

		assert.Equal(t, 1.0, testutil.ToFloat64(m.HTTP.requests.WithLabelValues("post", "404", "unmatched")))
	})

	t.Run("tracks in-flight requests", func(t *testing.T) {
		t.Parallel()
		m := newTestMetrics(t)
		var during float64
		handler := m.HTTP.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			during = testutil.ToFloat64(m.HTTP.inFlight)
			w.WriteHeader(http.StatusOK)
		}))

		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/health/alive", nil))

		assert.Equal(t, 1.0, during)
		assert.Equal(t, 0.0, testutil.ToFloat64(m.HTTP.inFlight))
	})

	t.Run("records latency and payload sizes", func(t *testing.T) {
		t.Parallel()
		m := newTestMetrics(t)
		handler := m.HTTP.Middleware(WithRoute("/version", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("x", 512)))
		})))

		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/version", strings.NewReader("payload")))

		require.Equal(t, 1, testutil.CollectAndCount(m.HTTP.duration))
		require.Equal(t, 1, testutil.CollectAndCount(m.HTTP.requestSize))
		require.Equal(t, 1, testutil.CollectAndCount(m.HTTP.responseSize))
	})
}

// A request under a sampled trace must attach a trace exemplar to the request
// counter and duration histogram, visible in the OpenMetrics exposition.
func TestHTTPMiddlewareAttachesTraceExemplar(t *testing.T) {
	t.Parallel()

	reg := prometheus.NewRegistry()
	m := New(reg)
	handler := m.HTTP.Middleware(WithRoute("/version",
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })))

	traceID := trace.TraceID{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	spanID := trace.SpanID{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	ctx := trace.ContextWithSpanContext(t.Context(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, "/version", nil))

	scrape := httptest.NewServer(promhttp.HandlerFor(reg, promhttp.HandlerOpts{EnableOpenMetrics: true}))
	t.Cleanup(scrape.Close)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, scrape.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "application/openmetrics-text;version=1.0.0")
	resp, err := scrape.Client().Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("Content-Type"), "application/openmetrics-text")

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	text := string(body)
	assert.Contains(t, text, "# EOF")
	// Exemplar label order is map-iteration dependent; accept either.
	assert.True(t,
		strings.Contains(text, `http_requests_total{code="200",endpoint="/version",method="get"} 1.0 # {trace_id="`+traceID.String()+`",span_id="`+spanID.String()+`"}`) ||
			strings.Contains(text, `http_requests_total{code="200",endpoint="/version",method="get"} 1.0 # {span_id="`+spanID.String()+`",trace_id="`+traceID.String()+`"}`),
		"counter carries the trace exemplar")
	assert.Contains(t, text, `trace_id="`+traceID.String()+`"`, "duration histogram bucket carries the exemplar")
}

func TestSetRouteOutsideMiddlewareIsNoop(t *testing.T) {
	t.Parallel()

	assert.NotPanics(t, func() { SetRoute(t.Context(), "/anything") })
}
