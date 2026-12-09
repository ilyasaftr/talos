package cache_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/talos/internal/cache"
)

func TestTracedCachePassesThroughOperations(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	memory, err := cache.NewMemoryCache[string](&cache.Config{TTL: time.Minute, MemoryMaxSize: 1 << 20, MemoryNumCounters: 1000}, "test")
	require.NoError(t, err)
	traced := cache.NewTraced[string](memory)

	_, ok, err := traced.Get(ctx, "key-1")
	require.NoError(t, err)
	assert.False(t, ok, "empty cache must miss")

	require.NoError(t, traced.Set(ctx, "key-1", "value-1", time.Minute))
	traced.Wait()

	value, ok, err := traced.Get(ctx, "key-1")
	require.NoError(t, err)
	require.True(t, ok, "stored value must hit")
	assert.Equal(t, "value-1", value)

	require.NoError(t, traced.Delete(ctx, "key-1"))
	traced.Wait()

	_, ok, err = traced.Get(ctx, "key-1")
	require.NoError(t, err)
	assert.False(t, ok, "deleted value must miss")

	assert.NotNil(t, traced.Metrics())
	require.NoError(t, traced.Close())
}
