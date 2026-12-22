package metrics

import (
	"context"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/ory/x/prometheusx"
)

// unmatchedRoute labels requests that no route claimed, so that arbitrary client
// paths can never become label values.
const unmatchedRoute = "unmatched"

// HTTPMetrics records request-level metrics for the public and admin HTTP surfaces.
// Names and labels follow the Talos monitoring docs. The endpoint label is always a
// route template (for example /v2alpha1/admin/issuedApiKeys/{key_id}), never a raw path.
type HTTPMetrics struct {
	requests     *prometheus.CounterVec   // http_requests_total{method,code,endpoint}
	duration     *prometheus.HistogramVec // http_request_duration_seconds{method,code,endpoint}
	requestSize  *prometheus.HistogramVec // http_request_size_bytes{method,code}
	responseSize *prometheus.HistogramVec // http_response_size_bytes{method,code}
	inFlight     prometheus.Gauge         // http_requests_in_flight
}

func newHTTPMetrics() *HTTPMetrics {
	statusLabels := []string{"method", "code"}
	endpointLabels := []string{"method", "code", "endpoint"}
	sizeBuckets := prometheus.ExponentialBuckets(256, 4, 8)

	return &HTTPMetrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total number of HTTP requests",
		}, endpointLabels),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "HTTP request latency in seconds",
			Buckets: prometheus.DefBuckets,
		}, endpointLabels),
		requestSize: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "http_request_size_bytes",
			Help:    "HTTP request payload size in bytes",
			Buckets: sizeBuckets,
		}, statusLabels),
		responseSize: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "http_response_size_bytes",
			Help:    "HTTP response payload size in bytes",
			Buckets: sizeBuckets,
		}, statusLabels),
		inFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "http_requests_in_flight",
			Help: "Number of HTTP requests currently being served",
		}),
	}
}

func (h *HTTPMetrics) register(reg prometheus.Registerer) {
	reg.MustRegister(h.requests, h.duration, h.requestSize, h.responseSize, h.inFlight)
}

// Middleware records metrics for every request served by next. It must wrap the
// whole handler so that unmatched requests are counted too. The request counter
// and duration histogram carry a trace exemplar when the request runs under a
// sampled trace, so latency outliers and error spikes can link to their trace in
// OpenMetrics scrapes. This middleware sits inside the otelhttp handler, so the
// span is already in the request context when the observation is recorded.
func (h *HTTPMetrics) Middleware(next http.Handler) http.Handler {
	endpoint := promhttp.WithLabelFromCtx("endpoint", routeFromContext)
	exemplar := promhttp.WithExemplarFromContext(prometheusx.ExemplarFromContext)

	handler := promhttp.InstrumentHandlerResponseSize(h.responseSize,
		promhttp.InstrumentHandlerRequestSize(h.requestSize, next))
	handler = promhttp.InstrumentHandlerCounter(h.requests, handler, endpoint, exemplar)
	handler = promhttp.InstrumentHandlerDuration(h.duration, handler, endpoint, exemplar)
	handler = promhttp.InstrumentHandlerInFlight(h.inFlight, handler)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), routeKey{}, &route{})))
	})
}

// routeKey carries the per-request route holder installed by Middleware.
type routeKey struct{}

// route is written by the handler that matched the request and read once it
// returns, always on the request goroutine, so it needs no synchronization.
type route struct{ template string }

// SetRoute records the route template for the in-flight request. It is a no-op
// when the context was not produced by HTTPMetrics.Middleware.
func SetRoute(ctx context.Context, template string) {
	if r, ok := ctx.Value(routeKey{}).(*route); ok {
		r.template = template
	}
}

// WithRoute returns a handler that records template as the request's endpoint
// label before delegating to next.
func WithRoute(template string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetRoute(r.Context(), template)
		next.ServeHTTP(w, r)
	})
}

func routeFromContext(ctx context.Context) string {
	if r, ok := ctx.Value(routeKey{}).(*route); ok && r.template != "" {
		return r.template
	}
	return unmatchedRoute
}
