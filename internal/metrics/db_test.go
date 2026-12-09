package metrics

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDBQueryMetricsRegistersLowCardinalityHistogram(t *testing.T) {
	t.Parallel()

	reg := prometheus.NewRegistry()
	queries := NewDBQueryMetrics()
	require.NoError(t, queries.Register(reg))
	require.Error(t, queries.Register(reg), "registering the same histogram twice must fail")

	queries.ObserveQuery("GetIssuedAPIKey", 2*time.Millisecond)
	queries.ObserveQuery("GetIssuedAPIKey", 3*time.Millisecond)
	queries.ObserveQuery("CreateIssuedAPIKey", 40*time.Millisecond)

	families, err := reg.Gather()
	require.NoError(t, err)
	require.Len(t, families, 1)
	family := families[0]
	assert.Equal(t, "talos_db_query_duration_seconds", family.GetName())
	assert.Equal(t, dto.MetricType_HISTOGRAM, family.GetType())

	observed := map[string]uint64{}
	for _, m := range family.GetMetric() {
		require.Len(t, m.GetLabel(), 1, "only the operation label is allowed")
		assert.Equal(t, "operation", m.GetLabel()[0].GetName())
		observed[m.GetLabel()[0].GetValue()] = m.GetHistogram().GetSampleCount()
	}
	assert.Equal(t, map[string]uint64{"GetIssuedAPIKey": 2, "CreateIssuedAPIKey": 1}, observed)
}
