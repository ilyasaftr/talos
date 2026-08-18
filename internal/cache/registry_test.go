// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

//go:build !commercial

package cache_test

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ory/herodot"
	"github.com/ory/x/configx"
	"github.com/ory/x/httpx"

	commercialregistry "github.com/ory/talos/commercial/registry"
	"github.com/ory/talos/internal/config"
	"github.com/ory/talos/internal/errdef"
	"github.com/ory/talos/internal/registry"
	"github.com/ory/talos/internal/testutil"
)

// TODO simplify this code

// TestEditionBehavior tests OSS cache availability through the production ServiceFactory.
// The klawu fork enables memory cache without a commercial license.
func TestEditionBehavior(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("Memory cache availability", func(t *testing.T) {
		t.Parallel()
		driver, err := testutil.InitDriver(t, "")
		require.NoError(t, err)
		t.Cleanup(func() { _ = driver.Close() })

		provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
			config.KeyCacheType.String():              "memory",
			config.KeyCacheMemoryMaxSize.String():     100 * 1024 * 1024,
			config.KeyCacheMemoryNumCounters.String(): 10000,
		}))

		propOpts, err := commercialregistry.Options(ctx, nil, slog.Default(), herodot.NewJSONWriter(nil))
		require.NoError(t, err)

		emitter := testutil.NewMockEmitter()
		factory, err := registry.NewServiceFactory(ctx, driver, provider, emitter, httpx.NewResilientClient(), propOpts.CacheFactories, propOpts.RateLimiterFactory, prometheus.NewRegistry())
		require.NoError(t, err)
		t.Cleanup(func() { _ = factory.Close() })

		_, err = factory.CreateAdmin(ctx)
		require.NoError(t, err)
	})

	t.Run("Redis cache requires a reachable Redis", func(t *testing.T) {
		t.Parallel()
		driver, err := testutil.InitDriver(t, "")
		require.NoError(t, err)
		t.Cleanup(func() { _ = driver.Close() })

		provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
			config.KeyCacheType.String():       "redis",
			config.KeyCacheRedisAddrs.String(): []string{"127.0.0.1:1"},
		}))

		emitter := testutil.NewMockEmitter()
		logger := slog.Default()
		propOpts, err := commercialregistry.Options(ctx, provider, logger, herodot.NewJSONWriter(nil))
		require.NoError(t, err)

		factory, err := registry.NewServiceFactory(ctx, driver, provider, emitter, httpx.NewResilientClient(), propOpts.CacheFactories, propOpts.RateLimiterFactory, prometheus.NewRegistry())
		require.NoError(t, err)
		t.Cleanup(func() { _ = factory.Close() })

		_, err = factory.CreateVerifier(ctx)
		require.Error(t, err)
		require.NotErrorIs(t, err, errdef.ErrPaymentRequired())
	})

	t.Run("Noop cache availability", func(t *testing.T) {
		t.Parallel()
		// Setup: Create real driver and provider configured for noop cache
		driver, err := testutil.InitDriver(t, "")
		require.NoError(t, err)
		t.Cleanup(func() { _ = driver.Close() })

		// Create provider with test defaults (noop cache is the default, set explicitly for clarity)
		provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
			config.KeyCacheType.String(): "noop",
		}))

		emitter := testutil.NewMockEmitter()
		logger := slog.Default()

		// Get OSS registry options
		propOpts, err := commercialregistry.Options(ctx, provider, logger, herodot.NewJSONWriter(nil))
		require.NoError(t, err)

		// Create ServiceFactory with production code
		factory, err := registry.NewServiceFactory(ctx, driver, provider, emitter, httpx.NewResilientClient(), propOpts.CacheFactories, nil, prometheus.NewRegistry())
		require.NoError(t, err)
		t.Cleanup(func() { _ = factory.Close() })

		// Test: Noop cache should work in OSS
		verifier, err := factory.CreateVerifier(ctx)
		require.NoError(t, err)
		require.NotNil(t, verifier)

		// Also test admin
		admin, err := factory.CreateAdmin(ctx)
		require.NoError(t, err)
		require.NotNil(t, admin)

		// Note: We can't easily inspect the internal cache type from outside,
		// but the fact that creation succeeded proves noop cache works in OSS
	})

	// Note: We don't test "unknown cache type" because config schema validation
	// rejects invalid cache types before they reach our production code.
	// Config validation is tested separately in config package tests.
}

// reviewed - @aeneasr - 2026-03-25
