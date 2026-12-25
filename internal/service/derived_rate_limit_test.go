package service_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"buf.build/go/protovalidate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/ory/talos/internal/ratelimit"
	"github.com/ory/talos/internal/service"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

// TestDerivedTokenRateLimitSealed_SharesParentBudget pins Phase C item C13
// of the Ory changelog plan: the parent key's rate-limit policy is sealed
// into the derived token's rl claim at derivation time, and derived
// verifications consume the parent's shared counter (the derived token's
// key ID is the parent key ID), denying once the budget is exhausted.
func TestDerivedTokenRateLimitSealed_SharesParentBudget(t *testing.T) {
	t.Parallel()

	svc, verifier, ctx := setupTestService(t)

	pv, err := protovalidate.New()
	require.NoError(t, err)
	pub := service.NewPublic(verifier, pv, ratelimit.NewMemoryGCRA())

	createResp, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name:    "C13 Rate Limited Parent",
		ActorId: "c13-rate-limit-test",
		Scopes:  []string{"read:users"},
		Ttl:     durationpb.New(24 * time.Hour),
		RateLimitPolicy: &talosv2alpha1.RateLimitPolicy{
			Quota:  2,
			Window: durationpb.New(time.Hour),
		},
	})
	require.NoError(t, err)
	require.NotNil(t, createResp.IssuedApiKey.RateLimitPolicy)
	parentSecret := createResp.Secret

	// A caller-supplied rl custom claim must not override the sealed
	// parent policy: rl is a reserved claim.
	custom, err := structpb.NewStruct(map[string]any{
		"rl": map[string]any{"quota": float64(1000000), "window_seconds": float64(3600)},
	})
	require.NoError(t, err)
	deriveResp, err := svc.DeriveToken(ctx, &talosv2alpha1.DeriveTokenRequest{
		Credential:   parentSecret,
		Algorithm:    talosv2alpha1.TokenAlgorithm_TOKEN_ALGORITHM_JWT,
		Ttl:          durationpb.New(time.Hour),
		CustomClaims: custom,
	})
	require.NoError(t, err)
	derivedToken := deriveResp.Token.Token
	require.NotEmpty(t, derivedToken)

	parts := strings.Split(derivedToken, ".")
	require.Len(t, parts, 3, "derived token should be a compact JWT")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	rl, ok := claims["rl"].(map[string]any)
	require.True(t, ok, "derived token must seal an rl claim object, got %v", claims["rl"])
	assert.InEpsilon(t, float64(2), rl["quota"], 0.001, "sealed quota must be the parent's, not the caller's")
	assert.InEpsilon(t, float64(3600), rl["window_seconds"], 0.001)

	// Two derived verifications fit the parent budget and report the policy.
	for i := range 2 {
		resp, err := pub.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: derivedToken})
		require.NoError(t, err)
		assert.True(t, resp.IsValid, "derived verification %d within quota should succeed", i+1)
		require.NotNil(t, resp.RateLimitPolicy)
		assert.Equal(t, int64(2), resp.RateLimitPolicy.Quota)
		require.NotNil(t, resp.RateLimitRemaining)
	}

	// The third derived verification exhausts the shared budget.
	resp, err := pub.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: derivedToken})
	require.NoError(t, err)
	assert.False(t, resp.IsValid, "derived verification past quota should be denied")
	assert.Equal(t,
		talosv2alpha1.VerificationErrorCode_VERIFICATION_ERROR_RATE_LIMITED,
		resp.GetErrorCode())

	// The counter is shared with the parent: the parent is now denied too,
	// including through the batch-verify path.
	resp, err = pub.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: parentSecret})
	require.NoError(t, err)
	assert.False(t, resp.IsValid, "parent verification after derived exhaustion should be denied")
	assert.Equal(t,
		talosv2alpha1.VerificationErrorCode_VERIFICATION_ERROR_RATE_LIMITED,
		resp.GetErrorCode())

	batch, err := pub.BatchVerifyAPIKeys(ctx, &talosv2alpha1.BatchVerifyApiKeysRequest{
		Requests: []*talosv2alpha1.VerifyApiKeyRequest{{Credential: derivedToken}},
	})
	require.NoError(t, err)
	require.Len(t, batch.Results, 1)
	assert.False(t, batch.Results[0].IsValid, "batch derived verification past quota should be denied")
	assert.Equal(t,
		talosv2alpha1.VerificationErrorCode_VERIFICATION_ERROR_RATE_LIMITED,
		batch.Results[0].GetErrorCode())
}
