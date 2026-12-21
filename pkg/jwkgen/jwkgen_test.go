package jwkgen_test

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/talos/pkg/jwkgen"
)

func TestGenerateSigningKeyJWKS_DefaultKidIsThumbprint(t *testing.T) {
	t.Parallel()

	raw, kid, err := jwkgen.GenerateSigningKeyJWKS("", "")
	require.NoError(t, err)
	assert.NotEmpty(t, kid, "empty kid argument must fall back to thumbprint kid")

	var parsed struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	require.Len(t, parsed.Keys, 1)
	assert.Equal(t, "ML-DSA-44", parsed.Keys[0]["alg"])
	assert.Equal(t, "AKP", parsed.Keys[0]["kty"])
	assert.Equal(t, "sig", parsed.Keys[0]["use"])
	assert.Equal(t, kid, parsed.Keys[0]["kid"])
}

func TestGenerateSigningKeyJWKS_DefaultKidIsRFC7638Thumbprint(t *testing.T) {
	t.Parallel()

	raw, kid, err := jwkgen.GenerateSigningKeyJWKS("", "")
	require.NoError(t, err)

	// The kid must be the RFC 7638 thumbprint of the key, base64url-encoded
	// without padding, so any standards-compliant consumer can recompute it.
	var set jose.JSONWebKeySet
	require.NoError(t, json.Unmarshal([]byte(raw), &set))
	require.Len(t, set.Keys, 1)

	tp, err := set.Keys[0].Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	want := base64.RawURLEncoding.EncodeToString(tp)

	assert.Equal(t, want, kid, "kid must equal the RFC 7638 SHA-256 thumbprint")
	assert.NotContains(t, kid, "=", "kid must use base64url without padding")
	assert.False(t, strings.ContainsAny(kid, "+/"), "kid must use base64url alphabet, not standard base64")
}

func TestGenerateSigningKeyJWKS_ExplicitKidIsPreserved(t *testing.T) {
	t.Parallel()

	raw, kid, err := jwkgen.GenerateSigningKeyJWKS("", "my-custom-kid")
	require.NoError(t, err)
	assert.Equal(t, "my-custom-kid", kid)

	var parsed struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	require.Len(t, parsed.Keys, 1)
	assert.Equal(t, "my-custom-kid", parsed.Keys[0]["kid"])
}

func TestGenerateSigningKeyJWKS_ExplicitMLDSA44(t *testing.T) {
	t.Parallel()

	raw, kid, err := jwkgen.GenerateSigningKeyJWKS("ML-DSA-44", "")
	require.NoError(t, err)
	assert.NotEmpty(t, kid)

	var parsed struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal([]byte(raw), &parsed))
	require.Len(t, parsed.Keys, 1)
	assert.Equal(t, "ML-DSA-44", parsed.Keys[0]["alg"])
	assert.Equal(t, "AKP", parsed.Keys[0]["kty"])
	assert.Equal(t, kid, parsed.Keys[0]["kid"])
}

func TestGenerateSigningKeyJWKS_UnsupportedAlgorithmErrors(t *testing.T) {
	t.Parallel()

	for _, alg := range []string{"ES256", "EdDSA", "RS256", "ML-DSA-65", "ML-DSA-87"} {
		_, _, err := jwkgen.GenerateSigningKeyJWKS(alg, "")
		require.Error(t, err, alg)
	}
}

func TestExtractSigningKeyID(t *testing.T) {
	t.Parallel()

	t.Run("returns the thumbprint kid", func(t *testing.T) {
		t.Parallel()

		raw, _, err := jwkgen.GenerateSigningKeyJWKS("", "")
		require.NoError(t, err)

		kid, err := jwkgen.ExtractSigningKeyID(raw)
		require.NoError(t, err)
		assert.NotEmpty(t, kid)
	})

	t.Run("returns the explicit kid", func(t *testing.T) {
		t.Parallel()

		raw, _, err := jwkgen.GenerateSigningKeyJWKS("", "explicit-kid")
		require.NoError(t, err)

		kid, err := jwkgen.ExtractSigningKeyID(raw)
		require.NoError(t, err)
		assert.Equal(t, "explicit-kid", kid)
	})

	t.Run("errors on empty JWKS", func(t *testing.T) {
		t.Parallel()

		_, err := jwkgen.ExtractSigningKeyID(`{"keys":[]}`)
		require.Error(t, err)
	})

	t.Run("errors on invalid JSON", func(t *testing.T) {
		t.Parallel()

		_, err := jwkgen.ExtractSigningKeyID(`not-json`)
		require.Error(t, err)
	})
}

func TestGenerateHMACSecret_Entropy(t *testing.T) {
	t.Parallel()

	a := jwkgen.GenerateHMACSecret()
	b := jwkgen.GenerateHMACSecret()
	// 32 random bytes, base64url without padding: 43 characters.
	assert.Len(t, a.Secret, 43)
	raw, err := base64.RawURLEncoding.DecodeString(a.Secret)
	require.NoError(t, err)
	assert.Len(t, raw, 32)
	assert.NotEqual(t, a.Secret, b.Secret)
	assert.NotEqual(t, a.ID, b.ID)
}
