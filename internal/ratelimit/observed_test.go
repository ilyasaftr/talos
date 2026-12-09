package ratelimit

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

type decisionSpy struct{ allowed, denied int }

func (s *decisionSpy) RecordRateLimitDecision(allowed bool) {
	if allowed {
		s.allowed++
		return
	}
	s.denied++
}

type stubLimiter struct {
	result *Result
	err    error
	closed bool
}

func (l *stubLimiter) Allow(_ context.Context, _ string, _ *talosv2alpha1.RateLimitPolicy) (*Result, error) {
	return l.result, l.err
}

func (l *stubLimiter) Enabled() bool { return true }

func (l *stubLimiter) Close() error {
	l.closed = true
	return nil
}

func TestObservedRecordsEnforcedDecisions(t *testing.T) {
	t.Parallel()

	policy := &talosv2alpha1.RateLimitPolicy{}

	t.Run("allowed decision is counted as allowed", func(t *testing.T) {
		t.Parallel()
		spy := &decisionSpy{}
		limiter := NewObserved(&stubLimiter{result: &Result{Allowed: true}}, spy)

		res, err := limiter.Allow(t.Context(), "key-1", policy)

		require.NoError(t, err)
		assert.True(t, res.Allowed)
		assert.Equal(t, decisionSpy{allowed: 1}, *spy)
	})

	t.Run("denied decision is counted as denied", func(t *testing.T) {
		t.Parallel()
		spy := &decisionSpy{}
		limiter := NewObserved(&stubLimiter{result: &Result{Allowed: false}}, spy)

		res, err := limiter.Allow(t.Context(), "key-1", policy)

		require.NoError(t, err)
		assert.False(t, res.Allowed)
		assert.Equal(t, decisionSpy{denied: 1}, *spy)
	})

	t.Run("errors propagate without a decision", func(t *testing.T) {
		t.Parallel()
		spy := &decisionSpy{}
		boom := errors.New("redis unavailable")
		limiter := NewObserved(&stubLimiter{err: boom}, spy)

		_, err := limiter.Allow(t.Context(), "key-1", policy)

		require.ErrorIs(t, err, boom)
		assert.Equal(t, decisionSpy{}, *spy)
	})
}

func TestObservedDelegatesEnabledAndClose(t *testing.T) {
	t.Parallel()

	delegate := &stubLimiter{}
	limiter := NewObserved(delegate, &decisionSpy{})

	assert.True(t, limiter.Enabled())
	require.NoError(t, limiter.Close())
	assert.True(t, delegate.closed)
}
