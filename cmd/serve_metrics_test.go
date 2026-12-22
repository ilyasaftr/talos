package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/x/configx"

	"github.com/ory/talos/internal/boot"
	talosconfig "github.com/ory/talos/internal/config"
	"github.com/ory/talos/internal/testutil"
)

// TestMetricsEndpointExposesTalosMetrics runs the real server wiring, sends traffic
// through the API surface, and scrapes /metrics from the metrics server. It swaps the
// process-wide Prometheus registry, so it must not run in parallel.
func TestMetricsEndpointExposesTalosMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	origRegisterer, origGatherer := prometheus.DefaultRegisterer, prometheus.DefaultGatherer
	prometheus.DefaultRegisterer, prometheus.DefaultGatherer = reg, reg
	t.Cleanup(func() {
		prometheus.DefaultRegisterer, prometheus.DefaultGatherer = origRegisterer, origGatherer
	})

	dsn := "sqlite://" + filepath.Join(t.TempDir(), "talos.db") + "?mode=rwc"
	preDriver, err := testutil.InitDriver(t, dsn)
	require.NoError(t, err, "pre-migrate database")
	require.NoError(t, preDriver.Close())

	provider := testutil.NewTestProviderWithSigningKeys(t, configx.WithValues(map[string]any{
		talosconfig.KeyDBDSN.String(): dsn,
	}))
	deps, cleanup, err := initializeServerDependencies(t.Context(), provider, boot.ModeAllInOne)
	t.Cleanup(cleanup)
	require.NoError(t, err)

	handler, err := boot.HTTPHandlerFromDependencies(t.Context(), deps, nil)
	require.NoError(t, err)
	api := httptest.NewServer(handler)
	t.Cleanup(api.Close)

	hc := testutil.NewTestHTTPClient(t)
	for _, path := range []string{"/health/alive", "/v2alpha1/derivedKeys/jwks.json", "/v2alpha1/admin/issuedApiKeys/key_unknown"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, api.URL+path, nil)
		require.NoError(t, err)
		resp, err := hc.Do(req)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	metricsSrv := createMetricsHTTPServer("unused-addr", deps.HealthChecker, reg)
	scrape := httptest.NewServer(metricsSrv.Handler)
	t.Cleanup(scrape.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, scrape.URL+"/metrics", nil)
	require.NoError(t, err)
	resp, err := hc.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	text := string(body)

	assert.Contains(t, text, `http_requests_total{code="200",endpoint="/health/alive",method="get"} 1`)
	assert.Contains(t, text, `endpoint="/v2alpha1/derivedKeys/jwks.json"`)
	assert.Contains(t, text, `endpoint="/v2alpha1/admin/issuedApiKeys/{key_id}"`)
	assert.NotContains(t, text, "key_unknown", "raw path values must never become label values")
	for _, name := range []string{
		"http_request_duration_seconds_bucket",
		"http_request_size_bytes_bucket",
		"http_response_size_bytes_bucket",
		"http_requests_in_flight",
		"talos_keys_created_total",
		"talos_ratelimit_decisions_total",
		"talos_db_max_open_connections",
		"go_goroutines",
		"process_cpu_seconds_total",
	} {
		assert.Contains(t, text, name)
	}
	assert.Contains(t, resp.Header.Get("Content-Type"), "text/plain", "classic text format without negotiation")

	// Scrapers that negotiate OpenMetrics receive that exposition format, the
	// only one that carries trace exemplars.
	req, err = http.NewRequestWithContext(t.Context(), http.MethodGet, scrape.URL+"/metrics", nil)
	require.NoError(t, err)
	req.Header.Set("Accept", "application/openmetrics-text;version=1.0.0")
	resp, err = hc.Do(req)
	require.NoError(t, err)
	body, err = io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("Content-Type"), "application/openmetrics-text")
	assert.Contains(t, string(body), "# EOF")
	assert.Contains(t, string(body), "http_requests_total")
}
