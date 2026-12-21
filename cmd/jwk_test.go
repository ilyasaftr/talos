package cmd

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/x/cmdx"
)

func parseJWKFromFile(t *testing.T, outputFile string) (jose.JSONWebKey, map[string]any) {
	t.Helper()
	data, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	var key jose.JSONWebKey
	require.NoError(t, json.Unmarshal(data, &key))
	raw := map[string]any{}
	require.NoError(t, json.Unmarshal(data, &raw))
	return key, raw
}

func parseJWKSFromFile(t *testing.T, outputFile string) (jose.JSONWebKey, map[string]any) {
	t.Helper()
	data, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	var set jose.JSONWebKeySet
	require.NoError(t, json.Unmarshal(data, &set))
	require.Len(t, set.Keys, 1)
	raw := map[string]any{}
	require.NoError(t, json.Unmarshal(data, &raw))
	keys, ok := raw["keys"].([]any)
	require.True(t, ok)
	require.Len(t, keys, 1)
	first, ok := keys[0].(map[string]any)
	require.True(t, ok)
	return set.Keys[0], first
}

func assertJWKFile(t *testing.T, outputFile, kty, alg, kid string) (jose.JSONWebKey, map[string]any) {
	t.Helper()
	key, raw := parseJWKFromFile(t, outputFile)
	assert.Equal(t, kty, raw["kty"])
	assert.Equal(t, alg, key.Algorithm)
	assert.Equal(t, kid, key.KeyID)
	return key, raw
}

func TestJWKGenerateMLDSA44(t *testing.T) {
	t.Parallel()

	t.Run("generate ML-DSA-44 key with all flags", func(t *testing.T) {
		t.Parallel()
		outputFile := filepath.Join(t.TempDir(), "key.json")
		_, _, err := cmdx.ExecCtx(t.Context(), NewRoot(), nil,
			"jwk", "generate", "ml-dsa-44", "--kid", "test-key-1", "--use", "sig", "--output", outputFile)
		require.NoError(t, err)
		key, raw := assertJWKFile(t, outputFile, "AKP", "ML-DSA-44", "test-key-1")
		assert.Equal(t, "sig", key.Use)
		assert.Contains(t, raw, "pub")
		assert.Contains(t, raw, "priv")
		priv, ok := key.Key.(*mldsa.PrivateKey)
		require.True(t, ok)
		assert.Equal(t, mldsa.MLDSA44(), priv.PublicKey().Parameters())
	})

	t.Run("generate ML-DSA-44 public key only", func(t *testing.T) {
		t.Parallel()
		outputFile := filepath.Join(t.TempDir(), "key.json")
		_, _, err := cmdx.ExecCtx(t.Context(), NewRoot(), nil,
			"jwk", "generate", "ml-dsa-44", "--public-only", "--output", outputFile)
		require.NoError(t, err)
		key, raw := parseJWKFromFile(t, outputFile)
		assert.Equal(t, "AKP", raw["kty"])
		assert.Contains(t, raw, "pub")
		assert.NotContains(t, raw, "priv", "public key should not have priv field")
		_, ok := key.Key.(*mldsa.PublicKey)
		assert.True(t, ok)
	})

	t.Run("generate ML-DSA-44 key as JWKS", func(t *testing.T) {
		t.Parallel()
		outputFile := filepath.Join(t.TempDir(), "key.json")
		_, _, err := cmdx.ExecCtx(t.Context(), NewRoot(), nil,
			"jwk", "generate", "ml-dsa-44", "--jwks", "--output", outputFile)
		require.NoError(t, err)
		key, raw := parseJWKSFromFile(t, outputFile)
		assert.Equal(t, "AKP", raw["kty"])
		assert.Equal(t, "ML-DSA-44", key.Algorithm)
	})

	t.Run("reject alg flag and classical subcommands", func(t *testing.T) {
		t.Parallel()
		for _, args := range [][]string{
			{"jwk", "generate", "ml-dsa-44", "--alg", "ML-DSA-44"},
			{"jwk", "generate", "eddsa"},
			{"jwk", "generate", "ecdsa"},
			{"jwk", "generate", "rsa"},
		} {
			args = append(args, "--output", filepath.Join(t.TempDir(), "key.json"))
			_, _, err := cmdx.ExecCtx(t.Context(), NewRoot(), nil, args...)
			require.Error(t, err, args)
		}
	})
}

func TestJWKGenerateHMAC(t *testing.T) {
	t.Parallel()

	t.Run("generate HMAC secret with default bits", func(t *testing.T) {
		t.Parallel()
		outputFile := filepath.Join(t.TempDir(), "key.json")
		_, _, err := cmdx.ExecCtx(t.Context(), NewRoot(), nil,
			"jwk", "generate", "hmac", "--kid", "hmac-secret-1", "--output", outputFile)
		require.NoError(t, err)
		key, _ := assertJWKFile(t, outputFile, "oct", "HS512", "hmac-secret-1")
		secret, ok := key.Key.([]byte)
		require.True(t, ok)
		assert.Len(t, secret, 64)
	})

	t.Run("reject non-multiple-of-8 bits", func(t *testing.T) {
		t.Parallel()
		_, _, err := cmdx.ExecCtx(t.Context(), NewRoot(), nil,
			"jwk", "generate", "hmac", "--bits", "100", "--output", filepath.Join(t.TempDir(), "key.json"))
		require.Error(t, err)
	})

	t.Run("reject bits below minimum", func(t *testing.T) {
		t.Parallel()
		_, _, err := cmdx.ExecCtx(t.Context(), NewRoot(), nil,
			"jwk", "generate", "hmac", "--bits", "128", "--output", filepath.Join(t.TempDir(), "key.json"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "below minimum of 256")
	})

	t.Run("reject public-only and alg flags", func(t *testing.T) {
		t.Parallel()
		for _, flag := range [][]string{{"--public-only"}, {"--alg", "HS256"}} {
			args := append([]string{"jwk", "generate", "hmac"}, flag...)
			args = append(args, "--output", filepath.Join(t.TempDir(), "key.json"))
			_, _, err := cmdx.ExecCtx(t.Context(), NewRoot(), nil, args...)
			require.Error(t, err, flag)
		}
	})
}

func TestJWKKeyUsability(t *testing.T) {
	t.Parallel()
	outputFile := filepath.Join(t.TempDir(), "key.json")
	rootCmd := NewRoot()
	rootCmd.SetArgs([]string{"jwk", "generate", "ml-dsa-44", "--output", outputFile})
	require.NoError(t, rootCmd.Execute())
	key, _ := parseJWKFromFile(t, outputFile)
	priv, ok := key.Key.(*mldsa.PrivateKey)
	require.True(t, ok)
	assert.NotNil(t, priv.PublicKey())
}

func TestJWKFingerprintDeterminism(t *testing.T) {
	t.Parallel()
	outputFile := filepath.Join(t.TempDir(), "key.json")
	rootCmd := NewRoot()
	rootCmd.SetArgs([]string{"jwk", "generate", "ml-dsa-44", "--output", outputFile})
	require.NoError(t, rootCmd.Execute())
	key, _ := parseJWKFromFile(t, outputFile)
	require.NotEmpty(t, key.KeyID)
	tp, err := key.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(tp), key.KeyID,
		"kid must equal the RFC 7638 SHA-256 thumbprint")
	assert.NotContains(t, key.KeyID, "=")
	assert.False(t, strings.ContainsAny(key.KeyID, "+/"))
}

func TestJWKHMACFingerprintIsRFC7638(t *testing.T) {
	t.Parallel()
	outputFile := filepath.Join(t.TempDir(), "hmac.json")
	rootCmd := NewRoot()
	rootCmd.SetArgs([]string{"jwk", "generate", "hmac", "--output", outputFile})
	require.NoError(t, rootCmd.Execute())
	key, _ := parseJWKFromFile(t, outputFile)
	secret, ok := key.Key.([]byte)
	require.True(t, ok)
	canonical := fmt.Sprintf(`{"k":%q,"kty":"oct"}`, base64.RawURLEncoding.EncodeToString(secret))
	sum := sha256.Sum256([]byte(canonical))
	assert.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), key.KeyID,
		"oct key kid must equal the RFC 7638 SHA-256 thumbprint")
	assert.NotContains(t, key.KeyID, "=")
}

func TestJWKCustomKIDOverride(t *testing.T) {
	t.Parallel()
	outputFile := filepath.Join(t.TempDir(), "key.json")
	rootCmd := NewRoot()
	rootCmd.SetArgs([]string{"jwk", "generate", "ml-dsa-44", "--kid", "custom-prod-key", "--output", outputFile})
	require.NoError(t, rootCmd.Execute())
	key, _ := parseJWKFromFile(t, outputFile)
	assert.Equal(t, "custom-prod-key", key.KeyID)
}

func TestJWKEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("non-existent parent directory", func(t *testing.T) {
		t.Parallel()
		outputFile := filepath.Join(t.TempDir(), "nonexistent", "subdir", "key.json")
		rootCmd := NewRoot()
		rootCmd.SetArgs([]string{"jwk", "generate", "ml-dsa-44", "--output", outputFile})
		err := rootCmd.Execute()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no such file or directory")
	})

	t.Run("special characters in filename", func(t *testing.T) {
		t.Parallel()
		outputFile := filepath.Join(t.TempDir(), "key-файл-🔑.json")
		rootCmd := NewRoot()
		rootCmd.SetArgs([]string{"jwk", "generate", "ml-dsa-44", "--output", outputFile})
		require.NoError(t, rootCmd.Execute())
		_, err := os.Stat(outputFile)
		require.NoError(t, err)
		parseJWKFromFile(t, outputFile)
	})

	t.Run("overwrite existing file", func(t *testing.T) {
		t.Parallel()
		outputFile := filepath.Join(t.TempDir(), "existing.json")
		require.NoError(t, os.WriteFile(outputFile, []byte("existing content"), 0o600))
		rootCmd := NewRoot()
		rootCmd.SetArgs([]string{"jwk", "generate", "ml-dsa-44", "--output", outputFile})
		require.NoError(t, rootCmd.Execute())
		data, err := os.ReadFile(outputFile)
		require.NoError(t, err)
		assert.NotEqual(t, "existing content", string(data))
		parseJWKFromFile(t, outputFile)
	})
}

func TestGetJWKSCmd(t *testing.T) {
	tc := setupTestServer(t)
	stdout, _ := tc.execNoErr(t, "jwk", "get")
	var jwks map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &jwks))
	assert.Contains(t, jwks, "keys", "JWKS should contain 'keys' field")
}
