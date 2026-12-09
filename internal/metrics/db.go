package metrics

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// DBQueryMetrics records database query latency. The only label is operation, the
// sqlc query name, so cardinality is bounded by the query set. It never carries SQL or IDs.
type DBQueryMetrics struct {
	duration *prometheus.HistogramVec // talos_db_query_duration_seconds{operation}
}

// NewDBQueryMetrics creates the query latency histogram. Call Register to expose it.
func NewDBQueryMetrics() *DBQueryMetrics {
	return &DBQueryMetrics{
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "talos_db_query_duration_seconds",
			Help:    "Database query latency in seconds, by sqlc query name",
			Buckets: []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
		}, []string{"operation"}),
	}
}

// Register adds the histogram to reg. It fails if a collector with the same name is already registered.
func (m *DBQueryMetrics) Register(reg prometheus.Registerer) error {
	return reg.Register(m.duration)
}

// ObserveQuery records the duration of one query. It implements persistence.QueryObserver.
func (m *DBQueryMetrics) ObserveQuery(operation string, duration time.Duration) {
	m.duration.WithLabelValues(operation).Observe(duration.Seconds())
}
