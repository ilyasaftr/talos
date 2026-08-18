// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

//go:build !commercial

package ratelimit

import (
	"context"
	"strings"

	"github.com/cockroachdb/errors"

	"github.com/ory/talos/internal/cache"
	internalrl "github.com/ory/talos/internal/ratelimit"
)

// NewLimiter returns a rate limiter for OSS builds.
// Supported backends: noop (default), memory, redis.
func NewLimiter(ctx context.Context, backend string, cfg *cache.Config) (Limiter, error) {
	switch strings.ToLower(strings.TrimSpace(backend)) {
	case "", "noop":
		return &NoopLimiter{}, nil
	case "memory":
		return internalrl.NewMemoryGCRA(), nil
	case "redis":
		return internalrl.NewRedisGCRA(cfg)
	default:
		return nil, errors.Errorf("unknown rate_limit.backend %q (want noop, memory, or redis)", backend)
	}
}

// reviewed - @aeneasr - 2026-03-25
