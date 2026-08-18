// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package ratelimit_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/ory/talos/internal/ratelimit"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

func TestMemoryGCRAEnforcesQuota(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	lim := ratelimit.NewMemoryGCRA()
	require.True(t, lim.Enabled())

	policy := &talosv2alpha1.RateLimitPolicy{
		Quota:  2,
		Window: durationpb.New(time.Minute),
	}

	r1, err := lim.Allow(ctx, "k1", policy)
	require.NoError(t, err)
	require.True(t, r1.Allowed)

	r2, err := lim.Allow(ctx, "k1", policy)
	require.NoError(t, err)
	require.True(t, r2.Allowed)

	r3, err := lim.Allow(ctx, "k1", policy)
	require.NoError(t, err)
	require.False(t, r3.Allowed)
	require.Equal(t, int64(0), r3.Remaining)

	// Different key is independent.
	r4, err := lim.Allow(ctx, "k2", policy)
	require.NoError(t, err)
	require.True(t, r4.Allowed)
}

func TestMemoryGCRANilPolicyAllows(t *testing.T) {
	t.Parallel()
	lim := ratelimit.NewMemoryGCRA()
	r, err := lim.Allow(t.Context(), "k", nil)
	require.NoError(t, err)
	require.True(t, r.Allowed)
}
