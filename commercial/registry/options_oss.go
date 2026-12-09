// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

//go:build !commercial

package registry

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/ory/talos/commercial/ratelimit"
	"github.com/ory/talos/internal/cache"
	"github.com/ory/talos/internal/config"
	"github.com/ory/talos/internal/logger"
	"github.com/ory/talos/internal/metrics"
	"github.com/ory/talos/internal/persistence"
	db "github.com/ory/talos/internal/persistence/sqlc/generated"
	"github.com/ory/x/contextx"

	"github.com/ory/herodot"
)

// Options returns feature options for the OSS edition (klawu fork).
// Registers memory/redis verification caches and Verify rate-limit backends,
// and exports database connection-pool metrics. Multi-tenancy middleware remains a no-op.
func Options(_ context.Context, _ config.ProviderInterface, _ *slog.Logger, _ herodot.Writer) (*FeatureOptions, error) {
	return &FeatureOptions{
		Contextualizer: &contextx.Default{},
		CacheFactories: map[string]CacheFactory{
			"noop": func(_ context.Context, _ *cache.Config, _ string) (cache.Cache[db.IssuedApiKey], error) {
				return cache.NewNoopCache[db.IssuedApiKey](), nil
			},
			"memory": func(_ context.Context, cfg *cache.Config, namespace string) (cache.Cache[db.IssuedApiKey], error) {
				c, err := cache.NewMemoryCache[db.IssuedApiKey](cfg, namespace)
				if err != nil {
					return nil, err
				}
				return c, nil
			},
			"redis": func(_ context.Context, cfg *cache.Config, namespace string) (cache.Cache[db.IssuedApiKey], error) {
				c, err := cache.NewRedisCache[db.IssuedApiKey](cfg, namespace)
				if err != nil {
					return nil, err
				}
				return c, nil
			},
		},
		DriverFactories: make(map[string]persistence.Factory),
		RegisterDatabaseMetrics: func(driver persistence.Persister, reg prometheus.Registerer, log *logger.Logger) {
			if err := reg.Register(metrics.NewDBStatsCollector(driver.DB(), nil, "talos")); err != nil {
				log.Warn("Database metrics not registered", slog.String("error", err.Error()))
			}
			queries := metrics.NewDBQueryMetrics()
			if err := queries.Register(reg); err != nil {
				log.Warn("Database query metrics not registered", slog.String("error", err.Error()))
				return
			}
			if observable, ok := driver.(persistence.QueryObservable); ok {
				observable.SetQueryObserver(queries)
			}
		},
		HTTPMiddleware: func() func(http.Handler) http.Handler {
			return func(next http.Handler) http.Handler { return next }
		},
		RateLimiterFactory: ratelimit.NewLimiter,
	}, nil
}

// reviewed - @aeneasr - 2026-03-25
