package service_test

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"

	"buf.build/go/protovalidate"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ory/x/configx"
	"github.com/ory/x/httpx"

	"github.com/ory/talos/internal/cache"
	"github.com/ory/talos/internal/crypto"
	"github.com/ory/talos/internal/events"
	"github.com/ory/talos/internal/lastused"
	"github.com/ory/talos/internal/metrics"
	db "github.com/ory/talos/internal/persistence/sqlc/generated"
	"github.com/ory/talos/internal/ratelimit"
	"github.com/ory/talos/internal/service"
	"github.com/ory/talos/internal/testutil"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

func newPermTestAdmin(t *testing.T, overrides map[string]any) (*service.Admin, *service.Public, *testutil.MockEmitter, context.Context) {
	t.Helper()
	ctx := testCtx(t)
	driver, err := testutil.InitDriver(t, "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = driver.Close() })

	cfg := baseTestConfig()
	maps.Copy(cfg, overrides)
	provider := testutil.NewTestProviderWithSigningKeys(t, configx.WithValues(cfg))
	keyService, err := crypto.NewKeyService(ctx, provider, httpx.NewResilientClient(), crypto.NoopKeyServiceMetrics())
	require.NoError(t, err)
	pv, err := protovalidate.New()
	require.NoError(t, err)
	tracker := lastused.New(ctx, driver, lastused.Config{QueueSize: 100, FlushSize: 100, FlushInterval: time.Hour, NumWorkers: 1})
	t.Cleanup(tracker.Close)

	emitter := testutil.NewMockEmitter()
	svc := service.NewAdminFromProvider(driver, provider, emitter, keyService, cache.NewNoopCache[db.IssuedApiKey](), pv, metrics.New(prometheus.NewRegistry()), tracker)
	public := service.NewPublic(svc.Verifier(), pv, &ratelimit.NoopLimiter{})
	return svc, public, emitter, ctx
}

func ceilingFor(perms []string, orgs ...string) *talosv2alpha1.PermissionCeiling {
	return &talosv2alpha1.PermissionCeiling{
		AllowNeverExpire: true,
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: perms, OrganizationIds: orgs},
		},
	}
}

func TestPerm_TokenPrefixesPerKindAndCreatorFields(t *testing.T) {
	t.Parallel()
	svc, _, _, ctx := newPermTestAdmin(t, nil)

	user, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "user token", ActorId: "user:u1",
		CreatorId: "u1", CreatorName: "Ilyasa", CreatorEmail: "ilyasa@klawu.com",
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: []string{"com.klawu.billing.read"}, OrganizationIds: []string{"org-a"}},
		},
	})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(user.Secret, "klawu_uat_"), user.Secret)
	assert.Equal(t, talosv2alpha1.TokenKind_TOKEN_KIND_USER, user.IssuedApiKey.TokenKind)
	assert.Equal(t, "klawu_uat", user.IssuedApiKey.DisplayPrefix)
	assert.Equal(t, "u1", user.IssuedApiKey.CreatorId)
	assert.Equal(t, "Ilyasa", user.IssuedApiKey.CreatorName)
	assert.Equal(t, "ilyasa@klawu.com", user.IssuedApiKey.CreatorEmail)
	require.Len(t, user.IssuedApiKey.Policies, 1)
	// Default TTL is 90 days.
	require.NotNil(t, user.IssuedApiKey.ExpireTime)
	assert.WithinDuration(t, time.Now().Add(90*24*time.Hour), user.IssuedApiKey.ExpireTime.AsTime(), time.Hour)
	assert.False(t, user.IssuedApiKey.ExpiringSoon)

	account, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "account token", ActorId: "org:org-a",
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: []string{"com.klawu.billing.read"}, OrganizationIds: []string{"org-a"}},
		},
	})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(account.Secret, "klawu_oat_"), account.Secret)
	assert.Equal(t, talosv2alpha1.TokenKind_TOKEN_KIND_ACCOUNT, account.IssuedApiKey.TokenKind)
}

func TestPerm_NeverExpireRequiresAckAndCeiling(t *testing.T) {
	t.Parallel()
	svc, _, _, ctx := newPermTestAdmin(t, nil)

	_, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "never", ActorId: "user:u1", Ttl: durationpb.New(0),
	})
	require.Error(t, err, "never-expire without acknowledgement must fail")

	resp, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "never", ActorId: "user:u1", Ttl: durationpb.New(0),
		NeverExpireAcknowledged: true,
	})
	require.NoError(t, err)
	assert.Nil(t, resp.IssuedApiKey.ExpireTime)

	// Ceiling that disallows never-expire wins even with ack.
	ceiling := ceilingFor([]string{"com.klawu.billing.read"}, "org-a")
	ceiling.AllowNeverExpire = false
	_, err = svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "never2", ActorId: "user:u1", Ttl: durationpb.New(0),
		NeverExpireAcknowledged: true, Ceiling: ceiling,
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: []string{"com.klawu.billing.read"}, OrganizationIds: []string{"org-a"}},
		},
	})
	require.Error(t, err)
}

func TestPerm_OldTokenAndBadChecksumRejected(t *testing.T) {
	t.Parallel()
	svc, public, _, ctx := newPermTestAdmin(t, nil)

	legacy := "talos_v1_Qixc9eno7AsY9gYxGU2tAFZf36gyPhnx2nNUpNvqexZun1jq7raV7c8VkrhyqPZR_AbC3XyZ789"
	resp, err := public.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: legacy})
	require.NoError(t, err)
	assert.False(t, resp.IsValid)
	assert.Equal(t, talosv2alpha1.VerificationErrorCode_VERIFICATION_ERROR_INVALID_FORMAT, resp.GetErrorCode())

	issued, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{Name: "k", ActorId: "user:u1"})
	require.NoError(t, err)
	forged := []byte(issued.Secret)
	if forged[len(forged)-1] == 'A' {
		forged[len(forged)-1] = 'B'
	} else {
		forged[len(forged)-1] = 'A'
	}
	resp, err = public.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: string(forged)})
	require.NoError(t, err)
	assert.False(t, resp.IsValid)
	assert.Equal(t, talosv2alpha1.VerificationErrorCode_VERIFICATION_ERROR_INVALID_FORMAT, resp.GetErrorCode())

	// Legacy and issued-shaped tokens cannot be imported.
	_, err = svc.ImportAPIKey(ctx, &talosv2alpha1.ImportApiKeyRequest{
		RawKey: legacy, Name: "legacy", ActorId: "user:u1",
	})
	require.Error(t, err)
	_, err = svc.ImportAPIKey(ctx, &talosv2alpha1.ImportApiKeyRequest{
		RawKey: issued.Secret, Name: "issued", ActorId: "user:u1",
	})
	require.Error(t, err)
}

func TestPerm_PerPolicyEmissionNoFlattening(t *testing.T) {
	t.Parallel()
	svc, public, _, ctx := newPermTestAdmin(t, nil)

	issued, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "multi-org", ActorId: "user:u1",
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: []string{"com.klawu.billing.read"}, OrganizationIds: []string{"org-a"}},
			{Permissions: []string{"com.klawu.billing.write"}, OrganizationIds: []string{"org-b"}, ResourceKind: "service", ServiceIds: []string{"svc-1"}},
		},
	})
	require.NoError(t, err)

	resp, err := public.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: issued.Secret})
	require.NoError(t, err)
	require.True(t, resp.IsValid)
	require.Len(t, resp.Policies, 2)
	// write is bound to org-b only; it must not appear for org-a.
	for _, p := range resp.Policies {
		if p.OrganizationIds[0] == "org-a" {
			assert.Equal(t, []string{"com.klawu.billing.read"}, p.Permissions)
		}
		if p.OrganizationIds[0] == "org-b" {
			assert.Equal(t, []string{"com.klawu.billing.write"}, p.Permissions)
			assert.Equal(t, "service", p.ResourceKind)
			assert.Equal(t, []string{"svc-1"}, p.ServiceIds)
		}
	}

	// Derived token carries the pol claim, narrowed to requested scopes.
	derived, err := svc.DeriveToken(ctx, &talosv2alpha1.DeriveTokenRequest{
		Credential: issued.Secret,
		Algorithm:  talosv2alpha1.TokenAlgorithm_TOKEN_ALGORITHM_JWT,
		Ttl:        durationpb.New(time.Hour),
		Scopes:     []string{"com.klawu.billing.write"},
	})
	require.NoError(t, err)
	claims := decodeJWTClaims(t, derived.Token.Token)
	pol, ok := claims["pol"].([]any)
	require.True(t, ok, "derived token must carry pol claim: %v", claims)
	require.Len(t, pol, 1)
	entry, ok := pol[0].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, []any{"org-b"}, entry["organization_ids"])
	assert.Equal(t, []any{"com.klawu.billing.write"}, entry["permissions"])

	// Verifying the derived token reconstructs policies.
	resp, err = public.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: derived.Token.Token})
	require.NoError(t, err)
	require.True(t, resp.IsValid)
	require.Len(t, resp.Policies, 1)
	assert.Equal(t, []string{"org-b"}, resp.Policies[0].OrganizationIds)
}

func TestPerm_RollRechecksMintCapAndEditsExpiry(t *testing.T) {
	t.Parallel()
	svc, _, _, ctx := newPermTestAdmin(t, nil)

	issued, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "roll", ActorId: "user:u1", CreatorId: "u1",
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: []string{"com.klawu.billing.read", "com.klawu.billing.write"}, OrganizationIds: []string{"org-a"}},
		},
	})
	require.NoError(t, err)
	keyID := issued.IssuedApiKey.KeyId

	// Missing ceiling fails closed.
	_, err = svc.RotateIssuedApiKey(ctx, &talosv2alpha1.RotateIssuedApiKeyRequest{KeyId: keyID})
	require.Error(t, err)

	// Demoted creator: ceiling no longer holds write.
	_, err = svc.RotateIssuedApiKey(ctx, &talosv2alpha1.RotateIssuedApiKeyRequest{
		KeyId:   keyID,
		Ceiling: ceilingFor([]string{"com.klawu.billing.read"}, "org-a"),
	})
	require.Error(t, err, "demoted creator must not roll unheld permissions")

	// Full ceiling + TTL edit at roll.
	rotated, err := svc.RotateIssuedApiKey(ctx, &talosv2alpha1.RotateIssuedApiKeyRequest{
		KeyId:   keyID,
		Ttl:     durationpb.New(30 * 24 * time.Hour),
		Ceiling: ceilingFor([]string{"com.klawu.billing.read", "com.klawu.billing.write"}, "org-a"),
	})
	require.NoError(t, err)
	require.NotNil(t, rotated.IssuedApiKey.ExpireTime)
	assert.WithinDuration(t, time.Now().Add(30*24*time.Hour), rotated.IssuedApiKey.ExpireTime.AsTime(), time.Hour)
	assert.True(t, strings.HasPrefix(rotated.Secret, "klawu_uat_"))
}

func TestPerm_UpdateExpireTimeAndExpiringSoon(t *testing.T) {
	t.Parallel()
	svc, _, _, ctx := newPermTestAdmin(t, nil)

	issued, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "edit", ActorId: "user:u1", Ttl: durationpb.New(7 * 24 * time.Hour),
	})
	require.NoError(t, err)
	assert.True(t, issued.IssuedApiKey.ExpiringSoon, "7d expiry is within the 14d window")
	keyID := issued.IssuedApiKey.KeyId

	// Clearing expiry without ack fails.
	_, err = svc.UpdateIssuedAPIKey(ctx, &talosv2alpha1.UpdateIssuedApiKeyRequest{
		IssuedApiKey: &talosv2alpha1.IssuedApiKey{KeyId: keyID},
		UpdateMask:   &fieldmaskpb.FieldMask{Paths: []string{"expire_time"}},
	})
	require.Error(t, err)

	// With ack it becomes never-expire.
	updated, err := svc.UpdateIssuedAPIKey(ctx, &talosv2alpha1.UpdateIssuedApiKeyRequest{
		IssuedApiKey:            &talosv2alpha1.IssuedApiKey{KeyId: keyID},
		UpdateMask:              &fieldmaskpb.FieldMask{Paths: []string{"expire_time"}},
		NeverExpireAcknowledged: true,
	})
	require.NoError(t, err)
	assert.Nil(t, updated.ExpireTime)
	assert.False(t, updated.ExpiringSoon)

	// Setting a new expiry works.
	exp := time.Now().Add(60 * 24 * time.Hour).UTC().Truncate(time.Second)
	updated, err = svc.UpdateIssuedAPIKey(ctx, &talosv2alpha1.UpdateIssuedApiKeyRequest{
		IssuedApiKey: &talosv2alpha1.IssuedApiKey{KeyId: keyID, ExpireTime: timestamppb.New(exp)},
		UpdateMask:   &fieldmaskpb.FieldMask{Paths: []string{"expire_time"}},
	})
	require.NoError(t, err)
	require.NotNil(t, updated.ExpireTime)
	assert.WithinDuration(t, exp, updated.ExpireTime.AsTime(), time.Second)
}

func TestPerm_OrganizationInventoryAndRevoke(t *testing.T) {
	t.Parallel()
	svc, public, _, ctx := newPermTestAdmin(t, nil)

	member, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "member", ActorId: "user:u1", CreatorId: "u1",
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: []string{"com.klawu.billing.read"}, OrganizationIds: []string{"org-a"}},
		},
	})
	require.NoError(t, err)
	account, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "account", ActorId: "org:org-a",
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: []string{"com.klawu.billing.read"}, OrganizationIds: []string{"org-a"}},
		},
	})
	require.NoError(t, err)
	other, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "other", ActorId: "user:u2",
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: []string{"com.klawu.billing.read"}, OrganizationIds: []string{"org-b"}},
		},
	})
	require.NoError(t, err)

	list, err := svc.ListOrganizationAPIKeys(ctx, &talosv2alpha1.ListOrganizationApiKeysRequest{OrganizationId: "org-a"})
	require.NoError(t, err)
	ids := make([]string, 0, len(list.IssuedApiKeys))
	for _, k := range list.IssuedApiKeys {
		ids = append(ids, k.KeyId)
	}
	assert.Contains(t, ids, member.IssuedApiKey.KeyId)
	assert.Contains(t, ids, account.IssuedApiKey.KeyId)
	assert.NotContains(t, ids, other.IssuedApiKey.KeyId)

	// Cross-org revoke is not found.
	_, err = svc.RevokeOrganizationAPIKey(ctx, &talosv2alpha1.RevokeOrganizationApiKeyRequest{
		OrganizationId: "org-b", KeyId: member.IssuedApiKey.KeyId,
	})
	require.Error(t, err)

	// Org admin revokes the member token.
	_, err = svc.RevokeOrganizationAPIKey(ctx, &talosv2alpha1.RevokeOrganizationApiKeyRequest{
		OrganizationId: "org-a", KeyId: member.IssuedApiKey.KeyId, CreatorId: "admin-1",
	})
	require.NoError(t, err)
	resp, err := public.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: member.Secret})
	require.NoError(t, err)
	assert.False(t, resp.IsValid)
}

func TestPerm_SelfRevokeNoOracle(t *testing.T) {
	t.Parallel()
	svc, public, _, ctx := newPermTestAdmin(t, nil)

	issued, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{Name: "leaked", ActorId: "user:u1"})
	require.NoError(t, err)

	for _, cred := range []string{
		issued.Secret,
		issued.Secret, // already revoked
		"talos_v1_Qixc9eno7AsY9gYxGU2tAFZf36gyPhnx2nNUpNvqexZun1jq7raV7c8VkrhyqPZR_AbC3XyZ789",
		"klawu_uat_garbage",
		"unknown-credential",
		"",
	} {
		_, err := public.RevokeApiKey(ctx, &talosv2alpha1.SelfRevokeApiKeyRequest{Credential: cred})
		require.NoError(t, err, "credential %q must get indistinguishable success", cred)
	}

	resp, err := public.VerifyAPIKey(ctx, &talosv2alpha1.VerifyApiKeyRequest{Credential: issued.Secret})
	require.NoError(t, err)
	assert.False(t, resp.IsValid, "presented token must be revoked")
}

func TestPerm_LegacyScopesRejected(t *testing.T) {
	t.Parallel()
	svc, _, _, ctx := newPermTestAdmin(t, nil)
	for _, scope := range []string{"com.klawu.api.billing.read", "marketplace.invoke:my-slug"} {
		_, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
			Name: "legacy", ActorId: "user:u1", Scopes: []string{scope},
		})
		require.Error(t, err, "scope %s must be rejected", scope)
	}
}

func TestPerm_AuditEventAttribution(t *testing.T) {
	t.Parallel()
	svc, _, emitter, ctx := newPermTestAdmin(t, nil)

	issued, err := svc.IssueApiKey(ctx, &talosv2alpha1.IssueApiKeyRequest{
		Name: "audited", ActorId: "user:u1", CreatorId: "u1",
		Policies: []*talosv2alpha1.TokenPolicy{
			{Permissions: []string{"com.klawu.billing.read"}, OrganizationIds: []string{"org-a"}},
		},
	})
	require.NoError(t, err)

	event := emitter.LastEventOfType(events.EventIssuedAPIKeyCreated)
	require.NotNil(t, event)
	assert.Equal(t, issued.IssuedApiKey.KeyId, event.KeyID)
	assert.Equal(t, "u1", event.CreatorID)
	assert.Equal(t, []string{"org-a"}, event.OrganizationIDs)
	assert.Equal(t, []string{"com.klawu.billing.read"}, event.Permissions)
	assert.Equal(t, "user", event.TokenKind)
}
