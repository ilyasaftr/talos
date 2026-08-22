// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package cache

import (
	"context"
	"fmt"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/dgraph-io/ristretto/v2"
)

// MemoryCache is an in-process Cache backed by ristretto.
type MemoryCache[T any] struct {
	c          *ristretto.Cache[string, T]
	defaultTTL time.Duration
	namespace  string
}

// NewMemoryCache builds a memory cache from Config.
func NewMemoryCache[T any](cfg *Config, namespace string) (*MemoryCache[T], error) {
	if cfg == nil {
		return nil, errors.New("cache config is required")
	}
	numCounters := cfg.MemoryNumCounters
	if numCounters <= 0 {
		numCounters = 1e7
	}
	maxCost := cfg.MemoryMaxSize
	if maxCost <= 0 {
		maxCost = 100 * 1024 * 1024
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	c, err := ristretto.NewCache(&ristretto.Config[string, T]{
		NumCounters: numCounters,
		MaxCost:     maxCost,
		BufferItems: 64,
		Metrics:     true,
	})
	if err != nil {
		return nil, errors.Wrap(err, "create ristretto cache")
	}
	return &MemoryCache[T]{c: c, defaultTTL: ttl, namespace: namespace}, nil
}

func (m *MemoryCache[T]) fullKey(ctx context.Context, key string) string {
	return BuildFullKey(ctx, m.namespace, key)
}

// Get retrieves a value from the in-memory cache.
func (m *MemoryCache[T]) Get(ctx context.Context, key string) (T, bool, error) {
	v, ok := m.c.Get(m.fullKey(ctx, key))
	if !ok {
		var zero T
		return zero, false, nil
	}
	return v, true, nil
}

// Set stores a value in the in-memory cache with TTL.
func (m *MemoryCache[T]) Set(ctx context.Context, key string, value T, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = m.defaultTTL
	}
	// Cost 1: entry-count oriented; MaxCost is treated as max entries when costs are 1.
	if ok := m.c.SetWithTTL(m.fullKey(ctx, key), value, 1, ttl); !ok {
		return errors.New("memory cache rejected set")
	}
	return nil
}

// Delete removes a value from the in-memory cache.
func (m *MemoryCache[T]) Delete(ctx context.Context, key string) error {
	m.c.Del(m.fullKey(ctx, key))
	return nil
}

// Close closes the cache.
func (m *MemoryCache[T]) Close() error {
	m.c.Close()
	return nil
}

// Metrics returns cache metrics.
func (m *MemoryCache[T]) Metrics() Metrics {
	if m.c.Metrics == nil {
		return &noopMetrics{}
	}
	return ristrettoMetrics{m: m.c.Metrics}
}

// Wait blocks until all pending operations complete.
func (m *MemoryCache[T]) Wait() {
	m.c.Wait()
}

type ristrettoMetrics struct {
	m *ristretto.Metrics
}

func (r ristrettoMetrics) Hits() uint64        { return r.m.Hits() }
func (r ristrettoMetrics) Misses() uint64      { return r.m.Misses() }
func (r ristrettoMetrics) Ratio() float64      { return r.m.Ratio() }
func (r ristrettoMetrics) KeysAdded() uint64   { return r.m.KeysAdded() }
func (r ristrettoMetrics) KeysEvicted() uint64 { return r.m.KeysEvicted() }
func (r ristrettoMetrics) KeysUpdated() uint64 { return r.m.KeysUpdated() }
func (r ristrettoMetrics) CostAdded() uint64   { return r.m.CostAdded() }
func (r ristrettoMetrics) CostEvicted() uint64 { return r.m.CostEvicted() }
func (r ristrettoMetrics) String() string      { return fmt.Sprintf("ristretto cache: %s", r.m.String()) }

var _ Cache[any] = (*MemoryCache[any])(nil)
