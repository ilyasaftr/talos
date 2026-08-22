// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package ratelimit

import (
	"context"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/redis/go-redis/v9"

	"github.com/ory/talos/internal/cache"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

// Redis GCRA via a single atomic Lua script.
// KEYS[1] = tat key
// ARGV = now_ms, emission_ms, window_ms, quota
// Returns: allowed (0/1), remaining, reset_at_ms
const gcraLua = `
local tat_key = KEYS[1]
local now = tonumber(ARGV[1])
local emission = tonumber(ARGV[2])
local window = tonumber(ARGV[3])
local quota = tonumber(ARGV[4])

local tat = tonumber(redis.call("GET", tat_key) or "0")
if tat < now then
  tat = now
end
local next_tat = tat + emission
local delay = next_tat - now
if delay <= window then
  redis.call("SET", tat_key, next_tat, "PX", math.floor(window * 2))
  local remaining = math.floor((window - delay) / emission)
  if remaining < 0 then remaining = 0 end
  local reset_at = next_tat - (quota * emission)
  if reset_at < now then reset_at = now end
  return {1, remaining, reset_at}
end
local reset_at = next_tat - window
if reset_at < now then reset_at = now end
return {0, 0, reset_at}
`

// RedisGCRA is a Redis-backed GCRA rate limiter.
type RedisGCRA struct {
	client redis.UniversalClient
	script *redis.Script
}

// NewRedisGCRA builds a Redis GCRA limiter using cache Redis settings.
func NewRedisGCRA(cfg *cache.Config) (*RedisGCRA, error) {
	if cfg == nil {
		return nil, errors.New("cache config is required for redis rate limiter")
	}
	if len(cfg.RedisAddrs) == 0 {
		return nil, errors.New("cache.redis.addrs is required for redis rate limiter")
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
	return &RedisGCRA{client: client, script: redis.NewScript(gcraLua)}, nil
}

func (l *RedisGCRA) Allow(ctx context.Context, keyID string, policy *talosv2alpha1.RateLimitPolicy) (*Result, error) {
	if policy == nil || policy.GetQuota() <= 0 || policy.GetWindow() == nil {
		return &Result{Allowed: true}, nil
	}
	quota := policy.GetQuota()
	window := policy.GetWindow().AsDuration()
	if window <= 0 {
		return &Result{Allowed: true}, nil
	}
	emission := window / time.Duration(quota)
	if emission <= 0 {
		emission = time.Nanosecond
	}

	now := time.Now()
	res, err := l.script.Run(
		ctx, l.client, []string{"talos:rl:tat:" + keyID},
		now.UnixMilli(),
		emission.Milliseconds(),
		window.Milliseconds(),
		quota,
	).Slice()
	if err != nil {
		return nil, errors.Wrap(err, "redis gcra")
	}
	if len(res) < 3 {
		return nil, errors.New("redis gcra: unexpected response")
	}
	allowed, _ := res[0].(int64)
	remaining, _ := res[1].(int64)
	resetMs, _ := res[2].(int64)
	return &Result{
		Allowed:   allowed == 1,
		Remaining: remaining,
		ResetAt:   time.UnixMilli(resetMs),
	}, nil
}

func (l *RedisGCRA) Enabled() bool { return true }

func (l *RedisGCRA) Close() error { return l.client.Close() }

var _ Limiter = (*RedisGCRA)(nil)
