package verifier

import (
	"crypto/mldsa"
	"encoding/base64"
	"testing"
	"time"

	stderrors "errors"

	"github.com/stretchr/testify/require"

	"github.com/ory/herodot"
	"github.com/ory/x/configx"
	"github.com/ory/x/httpx"

	talosconfig "github.com/ory/talos/internal/config"
	internalcrypto "github.com/ory/talos/internal/crypto"
	"github.com/ory/talos/internal/crypto/token"
	"github.com/ory/talos/internal/testutil"
)

func newKeyServiceFromURL(t *testing.T, jwksURL string) *internalcrypto.KeyService {
	t.Helper()

	provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
		talosconfig.KeyCredentialsDerivedTokensJWTSigningKeysURLs.String(): []string{jwksURL},
	}))

	ks, err := internalcrypto.NewKeyService(t.Context(), provider, httpx.NewResilientClient(), internalcrypto.NoopKeyServiceMetrics())
	require.NoError(t, err)
	return ks
}

func TestVerifyJWT(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	signer, err := token.NewJWTSigner(priv, "test-key-1")
	require.NoError(t, err)

	jwksURL := testutil.TestSigningKeyJWKSURLWithKey(t, priv, "test-key-1")
	v := NewVerifier(newKeyServiceFromURL(t, jwksURL))

	sign := func(exp time.Time) string {
		claims := token.NewClaims()
		claims.SetIssuer("talos")
		claims.SetSubject("user123")
		claims.SetAudience([]string{"api"})
		claims.SetIssuedAt(time.Now().Add(-time.Minute))
		claims.SetExpiration(exp)
		signed, err := signer.Sign(ctx, claims)
		require.NoError(t, err)
		return signed
	}

	t.Run("valid token", func(t *testing.T) {
		t.Parallel()
		claims, err := v.VerifyJWT(ctx, sign(time.Now().Add(time.Hour)), []string{"talos"}, 0)
		require.NoError(t, err)
		sub, _ := claims.Subject()
		require.Equal(t, "user123", sub)
	})

	t.Run("expired token", func(t *testing.T) {
		t.Parallel()
		_, err := v.VerifyJWT(ctx, sign(time.Now().Add(-time.Hour)), []string{"talos"}, 0)
		require.Error(t, err)
		require.Contains(t, err.Error(), "token expired")
	})

	t.Run("no keys available", func(t *testing.T) {
		t.Parallel()

		emptyURL := "base64://" + base64.StdEncoding.EncodeToString([]byte(`{"keys":[]}`))
		emptyVerifier := NewVerifier(newKeyServiceFromURL(t, emptyURL))

		_, err := emptyVerifier.VerifyJWT(ctx, "some.token.here", []string{"talos"}, 0)
		require.Error(t, err)
		herodotErr, ok := stderrors.AsType[*herodot.DefaultError](err)
		require.True(t, ok)
		require.Equal(t, 503, herodotErr.StatusCode())
		require.Contains(t, herodotErr.Reason(), "get signing keys")
	})
}

func TestVerifyMacaroon(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	// Macaroon verification never consults KeyService — a nil key service is
	// enough to prove the invariant that JWT key material is off the macaroon
	// verify path.
	v := NewVerifier(nil)

	t.Run("no HMAC secrets configured", func(t *testing.T) {
		t.Parallel()

		_, err := v.VerifyMacaroon(ctx, "token", nil, []string{"issuer"}, []string{"mc"}, 5*time.Minute)
		require.Error(t, err)
		herodotErr, ok := stderrors.AsType[*herodot.DefaultError](err)
		require.True(t, ok)
		require.Equal(t, 503, herodotErr.StatusCode())
		require.Contains(t, herodotErr.Reason(), "HMAC secrets")
	})

	t.Run("invalid token", func(t *testing.T) {
		t.Parallel()

		// Just ensure it reaches the verification step and fails on invalid token.
		_, err := v.VerifyMacaroon(ctx, "invalid-token-string", [][]byte{[]byte("some-hmac-secret-32-bytes-longxxx")}, []string{"https://issuer.com"}, []string{"mc"}, 5*time.Minute)
		require.Error(t, err)
	})
}

// reviewed - @aeneasr - 2026-03-26
