// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package ratelimit

import (
	"context"
	"sync"
	"time"

	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

// MemoryGCRA is a process-local GCRA rate limiter.
type MemoryGCRA struct {
	mu    sync.Mutex
	state map[string]time.Time // key_id -> theoretical arrival time (TAT)
}

// NewMemoryGCRA returns an in-memory GCRA limiter.
func NewMemoryGCRA() *MemoryGCRA {
	return &MemoryGCRA{state: make(map[string]time.Time)}
}

func (l *MemoryGCRA) Allow(_ context.Context, keyID string, policy *talosv2alpha1.RateLimitPolicy) (*Result, error) {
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
	l.mu.Lock()
	defer l.mu.Unlock()

	tat := l.state[keyID]
	if tat.Before(now) {
		tat = now
	}
	next := tat.Add(emission)
	delay := next.Sub(now)
	if delay <= window {
		l.state[keyID] = next
		remaining := int64((window - delay) / emission)
		if remaining < 0 {
			remaining = 0
		}
		// ResetAt: when the bucket would be fully replenished relative to TAT.
		resetAt := next.Add(-time.Duration(quota) * emission)
		if resetAt.Before(now) {
			resetAt = now
		}
		return &Result{Allowed: true, Remaining: remaining, ResetAt: resetAt}, nil
	}

	resetAt := next.Add(-window)
	if resetAt.Before(now) {
		resetAt = now
	}
	return &Result{Allowed: false, Remaining: 0, ResetAt: resetAt}, nil
}

func (l *MemoryGCRA) Enabled() bool { return true }

func (l *MemoryGCRA) Close() error { return nil }

var _ Limiter = (*MemoryGCRA)(nil)
