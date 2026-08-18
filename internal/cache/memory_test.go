// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package cache_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ory/talos/internal/cache"
	db "github.com/ory/talos/internal/persistence/sqlc/generated"
)

func TestMemoryCacheRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	c, err := cache.NewMemoryCache[db.IssuedApiKey](&cache.Config{
		TTL:               time.Minute,
		MemoryMaxSize:     10 * 1024 * 1024,
		MemoryNumCounters: 1000,
	}, "test")
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	key := "key-1"
	want := db.IssuedApiKey{KeyID: key, Name: "n", TokenPrefix: "talos", Version: 1}
	require.NoError(t, c.Set(ctx, key, want, 0))
	c.Wait()

	got, ok, err := c.Get(ctx, key)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, want.KeyID, got.KeyID)
	require.Equal(t, want.Name, got.Name)

	require.NoError(t, c.Delete(ctx, key))
	c.Wait()
	_, ok, err = c.Get(ctx, key)
	require.NoError(t, err)
	require.False(t, ok)
}
