// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package cache

import (
	"context"
	"encoding/json"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/redis/go-redis/v9"
)

// RedisCache stores JSON-encoded values in Redis.
type RedisCache[T any] struct {
	client     redis.UniversalClient
	defaultTTL time.Duration
	namespace  string
}

// NewRedisCache builds a Redis-backed cache from Config.
func NewRedisCache[T any](cfg *Config, namespace string) (*RedisCache[T], error) {
	if cfg == nil {
		return nil, errors.New("cache config is required")
	}
	if len(cfg.RedisAddrs) == 0 {
		return nil, errors.New("cache.redis.addrs is required for redis cache")
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	opts := &redis.UniversalOptions{
		Addrs:           cfg.RedisAddrs,
		Password:        cfg.RedisPassword,
		DB:              cfg.RedisDB,
		PoolSize:        cfg.RedisPoolSize,
		MinIdleConns:    cfg.RedisMinIdleConns,
		ConnMaxIdleTime: cfg.RedisConnMaxIdleTime,
		ConnMaxLifetime: cfg.RedisConnMaxLifetime,
	}
	if cfg.RedisTimeout > 0 {
		opts.DialTimeout = cfg.RedisTimeout
		opts.ReadTimeout = cfg.RedisTimeout
		opts.WriteTimeout = cfg.RedisTimeout
	}
	if cfg.RedisTLSEnabled {
		tlsCfg, err := cfg.RedisTLSConfig()
		if err != nil {
			return nil, err
		}
		opts.TLSConfig = tlsCfg
	}

	client := redis.NewUniversalClient(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, errors.Wrap(err, "redis ping")
	}

	return &RedisCache[T]{client: client, defaultTTL: ttl, namespace: namespace}, nil
}

func (r *RedisCache[T]) fullKey(ctx context.Context, key string) string {
	return BuildFullKey(ctx, r.namespace, key)
}

// Get retrieves a value from Redis.
func (r *RedisCache[T]) Get(ctx context.Context, key string) (T, bool, error) {
	var zero T
	raw, err := r.client.Get(ctx, r.fullKey(ctx, key)).Bytes()
	if errors.Is(err, redis.Nil) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, errors.Wrap(err, "redis get")
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return zero, false, errors.Wrap(err, "redis unmarshal")
	}
	return out, true, nil
}

// Set stores a value in Redis with TTL.
func (r *RedisCache[T]) Set(ctx context.Context, key string, value T, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = r.defaultTTL
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return errors.Wrap(err, "redis marshal")
	}
	if err := r.client.Set(ctx, r.fullKey(ctx, key), raw, ttl).Err(); err != nil {
		return errors.Wrap(err, "redis set")
	}
	return nil
}

// Delete removes a value from Redis.
func (r *RedisCache[T]) Delete(ctx context.Context, key string) error {
	if err := r.client.Del(ctx, r.fullKey(ctx, key)).Err(); err != nil {
		return errors.Wrap(err, "redis del")
	}
	return nil
}

// Close closes the Redis client.
func (r *RedisCache[T]) Close() error {
	return r.client.Close()
}

// Metrics returns cache metrics.
func (r *RedisCache[T]) Metrics() Metrics {
	return &noopMetrics{}
}

// Wait blocks until all pending operations complete.
func (r *RedisCache[T]) Wait() {}

var _ Cache[any] = (*RedisCache[any])(nil)
