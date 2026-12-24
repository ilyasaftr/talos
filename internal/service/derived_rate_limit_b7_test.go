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

	"github.com/ory/talos/internal/ratelimit"
	"github.com/ory/talos/internal/service"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

// TestDerivedTokenRateLimitB7_CurrentBehaviourBypassesParentLimit documents
// current behaviour for Phase B item B7 of the Ory changelog plan
// (workspace/ory-changelog-plan/PLAN.md): derived tokens are NOT sealed with
// the parent key's rate-limit policy.
//
// A parent key with quota 2/hour is issued, a derived token is minted, and
// the derived token is then verified well past the parent quota. Every
// derived verification succeeds, carries no rate-limit policy, and does not
// consume the parent counter (the parent still gets its full quota
// afterwards and is only then rate limited).
//
// This test intentionally pins the bypass. When derived-token rate-limit
// sealing is implemented (Phase C item C13, clean-room rl claim/caveat with
// a shared parent counter), this test must be flipped: derived verifications
// should share the parent budget and be denied once it is exhausted.
func TestDerivedTokenRateLimitB7_CurrentBehaviourBypassesParentLimit(t *testing.T) {
	t.Parallel()

	svc, verifier, ctx := setupTestService(t)

	pv, err := protovalidate.New()
	require.NoError(t, err)
	pub := service.NewPublic(verifier, pv, ratelimit.NewMemoryGCRA())

	createResp, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name:    "B7 Rate Limited Parent",
		ActorId: "b7-rate-limit-test",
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

	deriveResp, err := svc.DeriveToken(ctx, &talosv2alpha1.DeriveTokenRequest{
		Credential: parentSecret,
		Algorithm:  talosv2alpha1.TokenAlgorithm_TOKEN_ALGORITHM_JWT,
		Ttl:        durationpb.New(time.Hour),
	})
	require.NoError(t, err)
	derivedToken := deriveResp.Token.Token
	require.NotEmpty(t, derivedToken)

	// The derived JWT carries no sealed rate-limit (rl) claim.
	parts := strings.Split(derivedToken, ".")
	require.Len(t, parts, 3, "derived token should be a compact JWT")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	_, hasRL := claims["rl"]
	assert.False(t, hasRL, "current behaviour: no rl claim is sealed into the derived token")

	// Verify the derived token far past the parent quota of 2: all succeed,
	// none carries a rate-limit policy or remaining count.
	for i := range 5 {
		resp, err := pub.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: derivedToken})
		require.NoError(t, err)
		assert.True(t, resp.IsValid, "derived verification %d should succeed (current behaviour: bypass)", i+1)
		assert.Nil(t, resp.RateLimitPolicy, "derived verification %d carries no rate-limit policy", i+1)
		assert.Nil(t, resp.RateLimitRemaining, "derived verification %d carries no remaining count", i+1)
	}

	// The parent counter was not consumed by the derived verifications: the
	// parent still receives its full quota of 2, and only the third parent
	// verification is rate limited.
	for i := range 2 {
		resp, err := pub.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: parentSecret})
		require.NoError(t, err)
		assert.True(t, resp.IsValid, "parent verification %d within quota should succeed", i+1)
		require.NotNil(t, resp.RateLimitPolicy)
		assert.Equal(t, int64(2), resp.RateLimitPolicy.Quota)
	}

	resp, err := pub.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: parentSecret})
	require.NoError(t, err)
	assert.False(t, resp.IsValid, "parent verification past quota should be denied")
	assert.Equal(t,
		talosv2alpha1.VerificationErrorCode_VERIFICATION_ERROR_RATE_LIMITED,
		resp.GetErrorCode())
}
