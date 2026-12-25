package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunHealthcheckOK(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/health/alive", r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	require.NoError(t, runHealthcheck(context.Background(), srv.URL+"/health/alive", 5*time.Second))
}

func TestRunHealthcheckUnhealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	require.Error(t, runHealthcheck(context.Background(), srv.URL+"/health/alive", 5*time.Second))
}

func TestRunHealthcheckUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	url := srv.URL
	srv.Close()

	require.Error(t, runHealthcheck(context.Background(), url+"/health/alive", time.Second))
}

func TestDefaultHealthcheckURL(t *testing.T) {
	t.Setenv("METRICS_ADDR", "")
	assert.Equal(t, "http://127.0.0.1:4422/health/alive", defaultHealthcheckURL())

	t.Setenv("METRICS_ADDR", "0.0.0.0:4422")
	assert.Equal(t, "http://127.0.0.1:4422/health/alive", defaultHealthcheckURL())

	t.Setenv("METRICS_ADDR", "127.0.0.1:9999")
	assert.Equal(t, "http://127.0.0.1:9999/health/alive", defaultHealthcheckURL())

	t.Setenv("METRICS_ADDR", "garbage")
	assert.Equal(t, "http://127.0.0.1:4422/health/alive", defaultHealthcheckURL())
}
