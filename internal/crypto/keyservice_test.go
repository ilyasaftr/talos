package crypto

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/herodot"

	"github.com/ory/talos/internal/contextx"

	talosconfig "github.com/ory/talos/internal/config"
	"github.com/ory/talos/internal/testutil"

	"github.com/ory/x/configx"
	"github.com/ory/x/httpx"
)

// newTestKeyServiceWithURL creates a KeyService backed by a provider with signing key URLs.
func newTestKeyServiceWithURL(t *testing.T, jwksURL string) *KeyService {
	t.Helper()
	provider := &tenantSigningURLProvider{
		urlsByNID: map[string][]string{
			// Default NID (uuid.Nil) gets the URL
			uuid.Nil.String(): {jwksURL},
		},
	}
	ks, err := NewKeyService(t.Context(), provider, httpx.NewResilientClient(), NoopKeyServiceMetrics())
	require.NoError(t, err)
	return ks
}

func TestKeyService_LoadSigningKeys(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(t.Context(), contextx.NIDKey{}, uuid.Nil)

	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	pub := priv.PublicKey()

	jwksURL := testutil.TestSigningKeyJWKSURLWithKey(t, priv, "test-key-1")
	ks := newTestKeyServiceWithURL(t, jwksURL)

	t.Run("LoadSigningKeys returns keys", func(t *testing.T) {
		loaded, err := ks.LoadSigningKeys(ctx)
		require.NoError(t, err)
		assert.Len(t, loaded.Keys, 1)
	})

	t.Run("ListActiveSigningKeys returns keys", func(t *testing.T) {
		loaded, err := ks.ListActiveSigningKeys(ctx)
		require.NoError(t, err)
		assert.Len(t, loaded.Keys, 1)
	})

	t.Run("GetActiveSigningKey returns first key", func(t *testing.T) {
		activeKey, err := ks.GetActiveSigningKey(ctx)
		require.NoError(t, err)
		kid := activeKey.KeyID
		assert.Equal(t, "test-key-1", kid)
	})

	t.Run("GetActiveSigningKey returns key with public component", func(t *testing.T) {
		activeKey, err := ks.GetActiveSigningKey(ctx)
		require.NoError(t, err)

		privKey, ok := activeKey.Key.(*mldsa.PrivateKey)
		require.True(t, ok, "expected *mldsa.PrivateKey")
		assert.True(t, pub.Equal(privKey.PublicKey()))
	})
}

func TestKeyServiceMultipleKeys(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(t.Context(), contextx.NIDKey{}, uuid.Nil)

	priv1, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	priv2, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	keySet := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: priv1, KeyID: "key-1", Algorithm: string(jose.MLDSA87)},
		{Key: priv2, KeyID: "key-2", Algorithm: string(jose.MLDSA87), Use: "sig"},
	}}
	data, err := json.Marshal(keySet)
	require.NoError(t, err)
	jwksURL := "base64://" + base64.StdEncoding.EncodeToString(data)

	ks := newTestKeyServiceWithURL(t, jwksURL)

	t.Run("GetActiveSigningKey prefers key with sig usage", func(t *testing.T) {
		activeKey, err := ks.GetActiveSigningKey(ctx)
		require.NoError(t, err)
		assert.Equal(t, "key-2", activeKey.KeyID)
	})

	t.Run("ListActiveSigningKeys returns all keys", func(t *testing.T) {
		loaded, err := ks.ListActiveSigningKeys(ctx)
		require.NoError(t, err)
		assert.Len(t, loaded.Keys, 2)
	})
}

// twoKeyJWKSURL is a local convenience wrapper that builds a base64:// JWKS
// URL with kid="key-1" and kid="key-2" via testutil.TestTwoKeyJWKSURL.
func twoKeyJWKSURL(t *testing.T, useSigOnSecond bool) string {
	t.Helper()
	return testutil.TestTwoKeyJWKSURL(t, "key-1", "key-2", useSigOnSecond)
}

func TestKeyService_GetActiveSigningKey_KIDHint(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(t.Context(), contextx.NIDKey{}, uuid.Nil)
	nilNID := uuid.Nil.String()

	t.Run("kid hint matches selects that key", func(t *testing.T) {
		t.Parallel()

		provider := &tenantSigningURLProvider{
			urlsByNID:         map[string][]string{nilNID: {twoKeyJWKSURL(t, true)}},
			signingKeyIDByNID: map[string]string{nilNID: "key-1"},
		}
		ks, err := NewKeyService(ctx, provider, httpx.NewResilientClient(), NoopKeyServiceMetrics())
		require.NoError(t, err)

		active, err := ks.GetActiveSigningKey(ctx)
		require.NoError(t, err)
		kid := active.KeyID
		assert.Equal(t, "key-1", kid, "kid hint must override use:sig preference")
	})

	t.Run("kid hint missing returns InternalError", func(t *testing.T) {
		t.Parallel()

		provider := &tenantSigningURLProvider{
			urlsByNID:         map[string][]string{nilNID: {twoKeyJWKSURL(t, true)}},
			signingKeyIDByNID: map[string]string{nilNID: "key-unknown"},
		}
		ks, err := NewKeyService(ctx, provider, httpx.NewResilientClient(), NoopKeyServiceMetrics())
		require.NoError(t, err)

		_, err = ks.GetActiveSigningKey(ctx)
		require.Error(t, err)

		var herr *herodot.DefaultError
		require.ErrorAs(t, err, &herr)
		assert.Equal(t, http.StatusInternalServerError, herr.StatusCode())
		assert.Equal(t, "key-unknown", herr.Details()["signing_key_id"])
	})

	t.Run("no kid hint prefers use:sig", func(t *testing.T) {
		t.Parallel()

		provider := &tenantSigningURLProvider{
			urlsByNID: map[string][]string{nilNID: {twoKeyJWKSURL(t, true)}},
		}
		ks, err := NewKeyService(ctx, provider, httpx.NewResilientClient(), NoopKeyServiceMetrics())
		require.NoError(t, err)

		active, err := ks.GetActiveSigningKey(ctx)
		require.NoError(t, err)
		kid := active.KeyID
		assert.Equal(t, "key-2", kid)
	})

	t.Run("no kid hint and no use:sig returns first key", func(t *testing.T) {
		t.Parallel()

		provider := &tenantSigningURLProvider{
			urlsByNID: map[string][]string{nilNID: {twoKeyJWKSURL(t, false)}},
		}
		ks, err := NewKeyService(ctx, provider, httpx.NewResilientClient(), NoopKeyServiceMetrics())
		require.NoError(t, err)

		active, err := ks.GetActiveSigningKey(ctx)
		require.NoError(t, err)
		kid := active.KeyID
		assert.Equal(t, "key-1", kid)
	})

	t.Run("empty kid hint falls back to default selection", func(t *testing.T) {
		t.Parallel()

		provider := &tenantSigningURLProvider{
			urlsByNID:         map[string][]string{nilNID: {twoKeyJWKSURL(t, true)}},
			signingKeyIDByNID: map[string]string{nilNID: ""},
		}
		ks, err := NewKeyService(ctx, provider, httpx.NewResilientClient(), NoopKeyServiceMetrics())
		require.NoError(t, err)

		active, err := ks.GetActiveSigningKey(ctx)
		require.NoError(t, err)
		kid := active.KeyID
		assert.Equal(t, "key-2", kid, "empty kid hint should not override use:sig selection")
	})
}

func TestKeyService_NoURLsConfigured(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(t.Context(), contextx.NIDKey{}, uuid.Nil)

	// Provider with no signing key URLs
	provider := &tenantSigningURLProvider{
		urlsByNID: map[string][]string{},
	}
	ks, err := NewKeyService(t.Context(), provider, httpx.NewResilientClient(), NoopKeyServiceMetrics())
	require.NoError(t, err)

	t.Run("GetActiveSigningKey returns error when no URLs configured", func(t *testing.T) {
		_, err := ks.GetActiveSigningKey(ctx)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no signing key URLs configured")
	})

	t.Run("LoadSigningKeys returns error when no URLs configured", func(t *testing.T) {
		_, err := ks.LoadSigningKeys(ctx)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no signing key URLs configured")
	})
}

func TestKeyService_ErrorsDoNotLeakKeyMaterial(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(t.Context(), contextx.NIDKey{}, uuid.Nil)

	t.Run("fetch failure does not leak the base64 payload", func(t *testing.T) {
		t.Parallel()

		// An invalid base64 payload with a recognizable marker stands in for a private JWKS.
		const secretPayload = "SECRETMARKER!!!not-base64"
		ks := newTestKeyServiceWithURL(t, "base64://"+secretPayload)

		_, err := ks.LoadSigningKeys(ctx)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), secretPayload)
		assert.NotContains(t, err.Error(), "SECRETMARKER")
		assert.Contains(t, err.Error(), "urls[0]")
	})

	t.Run("parse failure does not leak decoded key material", func(t *testing.T) {
		t.Parallel()

		// Valid base64 but invalid JWKS so parsing fails after a successful fetch.
		const secretJWKS = `{"keys":[{"kty":"oct","k":"SECRETKEYMATERIALAAAA"`
		encoded := base64.StdEncoding.EncodeToString([]byte(secretJWKS))
		ks := newTestKeyServiceWithURL(t, "base64://"+encoded)

		_, err := ks.LoadSigningKeys(ctx)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "SECRETKEYMATERIAL")
		assert.NotContains(t, err.Error(), encoded)
		assert.Contains(t, err.Error(), "urls[0]")
	})
}

type tenantSigningURLProvider struct {
	urlsByNID         map[string][]string
	signingKeyIDByNID map[string]string
}

func (p *tenantSigningURLProvider) String(ctx context.Context, key talosconfig.Key) string {
	if key != talosconfig.KeyCredentialsDerivedTokensJWTSigningKeyID {
		return ""
	}
	return p.signingKeyIDByNID[contextx.NetworkIDFromContext(ctx).String()]
}

func (p *tenantSigningURLProvider) Strings(ctx context.Context, key talosconfig.Key) []string {
	if key != talosconfig.KeyCredentialsDerivedTokensJWTSigningKeysURLs {
		return nil
	}

	return p.urlsByNID[contextx.NetworkIDFromContext(ctx).String()]
}
func (p *tenantSigningURLProvider) Bool(_ context.Context, _ talosconfig.Key) bool { return false }
func (p *tenantSigningURLProvider) Int(_ context.Context, _ talosconfig.Key) int   { return 0 }
func (p *tenantSigningURLProvider) Float64(_ context.Context, _ talosconfig.Key) float64 {
	return 0
}

func (p *tenantSigningURLProvider) Duration(_ context.Context, _ talosconfig.Key) time.Duration {
	return 0
}
func (p *tenantSigningURLProvider) Get(_ context.Context, _ talosconfig.Key) any { return nil }
func (p *tenantSigningURLProvider) Set(_ context.Context, _ talosconfig.Key, _ any) error {
	return nil
}

func (p *tenantSigningURLProvider) Unmarshal(_ context.Context, _ talosconfig.Key, _ any) error {
	return nil
}

func (p *tenantSigningURLProvider) ActiveRetiredValues(_ context.Context, _ talosconfig.Key) ([]string, error) {
	return nil, nil
}

func (p *tenantSigningURLProvider) UnderlyingProvider(_ context.Context) *configx.Provider {
	return nil
}

func encodeJWKSURL(jwks string) string {
	return "base64://" + base64.StdEncoding.EncodeToString([]byte(jwks))
}

func firstKeyID(t *testing.T, set jose.JSONWebKeySet) string {
	t.Helper()
	require.Len(t, set.Keys, 1)
	return set.Keys[0].KeyID
}

func TestKeyService_LoadSigningKeysIsTenantScoped(t *testing.T) {
	t.Parallel()

	tenant1ID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	tenant2ID := uuid.Must(uuid.FromString("22222222-2222-2222-2222-222222222222"))

	priv1, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	priv2, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	provider := &tenantSigningURLProvider{
		urlsByNID: map[string][]string{
			tenant1ID.String(): {testutil.TestSigningKeyJWKSURLWithKey(t, priv1, "tenant1-key")},
			tenant2ID.String(): {testutil.TestSigningKeyJWKSURLWithKey(t, priv2, "tenant2-key")},
		},
	}

	ks, err := NewKeyService(t.Context(), provider, httpx.NewResilientClient(), NoopKeyServiceMetrics())
	require.NoError(t, err)

	tenant1Ctx := context.WithValue(t.Context(), contextx.NIDKey{}, tenant1ID)
	tenant2Ctx := context.WithValue(t.Context(), contextx.NIDKey{}, tenant2ID)

	keysTenant1, err := ks.LoadSigningKeys(tenant1Ctx)
	require.NoError(t, err)
	assert.Equal(t, "tenant1-key", firstKeyID(t, keysTenant1))

	keysTenant2, err := ks.LoadSigningKeys(tenant2Ctx)
	require.NoError(t, err)
	assert.Equal(t, "tenant2-key", firstKeyID(t, keysTenant2))

	cachedTenant1, err := ks.LoadSigningKeys(tenant1Ctx)
	require.NoError(t, err)
	assert.Equal(t, "tenant1-key", firstKeyID(t, cachedTenant1))
}

func TestKeyService_RejectsNonMLDSA87Keys(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(t.Context(), contextx.NIDKey{}, uuid.Nil)

	t.Run("symmetric oct key rejected", func(t *testing.T) {
		t.Parallel()
		ks := newTestKeyServiceWithURL(t, testutil.TestSigningKeyJWKSURLWithHMAC(t))
		_, err := ks.LoadSigningKeys(ctx)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ML-DSA-87")
	})

	t.Run("ML-DSA-65 key rejected", func(t *testing.T) {
		t.Parallel()
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		data, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: priv, KeyID: "k65", Algorithm: "ML-DSA-65", Use: "sig"},
		}})
		require.NoError(t, err)
		ks := newTestKeyServiceWithURL(t, "base64://"+base64.StdEncoding.EncodeToString(data))
		_, err = ks.LoadSigningKeys(ctx)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ML-DSA-87")
	})

	t.Run("Ed25519 key rejected", func(t *testing.T) {
		t.Parallel()
		// A legacy OKP JWK as produced by the old eddsa generator.
		const edJWKS = `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"legacy","use":"sig","alg":"EdDSA"}]}`
		ks := newTestKeyServiceWithURL(t, encodeJWKSURL(edJWKS))
		_, err := ks.LoadSigningKeys(ctx)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ML-DSA-87")
	})
}

// NOT reviewed - @aeneasr - 2026-03-26 - needs re-review once keyservice is changed.

func TestKeyService_JWKSCap(t *testing.T) {
	t.Parallel()
	ctx := context.WithValue(t.Context(), contextx.NIDKey{}, uuid.Nil)

	t.Run("oversized https JWKS rejected", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"keys":[],"pad":"` + strings.Repeat("a", maxJWKSBytes) + `"}`))
		}))
		defer srv.Close()
		ks := newTestKeyServiceWithURL(t, srv.URL)
		_, err := ks.LoadSigningKeys(ctx)
		require.Error(t, err, "JWKS over 1 MiB must fail to load")
	})

	t.Run("oversized base64 JWKS rejected", func(t *testing.T) {
		t.Parallel()
		big := base64.StdEncoding.EncodeToString([]byte(`{"keys":[],"pad":"` + strings.Repeat("a", maxJWKSBytes) + `"}`))
		ks := newTestKeyServiceWithURL(t, "base64://"+big)
		_, err := ks.LoadSigningKeys(ctx)
		require.Error(t, err, "JWKS over 1 MiB must fail to load from any source")
		assert.Contains(t, err.Error(), "exceeds")
	})
}
