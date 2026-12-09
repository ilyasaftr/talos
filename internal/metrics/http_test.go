package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestSetRouteOutsideMiddlewareIsNoop(t *testing.T) {
	t.Parallel()

	assert.NotPanics(t, func() { SetRoute(t.Context(), "/anything") })
}
