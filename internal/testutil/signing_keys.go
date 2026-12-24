package testutil

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

// TestSigningKeyJWKSURL generates an ML-DSA-87 signing key pair and
// returns a base64:// URL containing the serialized JWK set. The URL
// can be used directly as a signing_keys.urls config value, exercising
// the same fetcher path as production.
func TestSigningKeyJWKSURL(tb testing.TB) string {
	tb.Helper()

	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(tb, err)

	return mldsaPrivateKeyToJWKSURL(tb, priv, "test-signing-key-1")
}

// TestSigningKeyJWKSURLWithKey generates a base64:// JWKS URL from the
// given ML-DSA-87 private key and key ID. Use this when the test needs
// access to the private key (e.g. to manually sign JWTs for
// verification testing).
func TestSigningKeyJWKSURLWithKey(tb testing.TB, priv *mldsa.PrivateKey, keyID string) string {
	tb.Helper()
	return mldsaPrivateKeyToJWKSURL(tb, priv, keyID)
}

// TestSigningKeyJWKSURLWithHMAC generates a base64:// JWKS URL
// containing both an ML-DSA-87 key and an HMAC (oct) key. KeyService
// rejects non-ML-DSA-87 keys at load, so this exercises that rejection:
// a symmetric secret must never sit in the signing-keys config.
func TestSigningKeyJWKSURLWithHMAC(tb testing.TB) string {
	tb.Helper()

	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(tb, err)

	hmacSecret := make([]byte, 32)
	_, err = rand.Read(hmacSecret)
	require.NoError(tb, err)

	return jwksToBase64URL(tb, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		newMLDSA87JWK(priv, "test-mldsa-key"),
		{Key: hmacSecret, KeyID: "test-hmac-key", Algorithm: "HS256", Use: "sig"},
	}})
}

func mldsaPrivateKeyToJWKSURL(tb testing.TB, priv *mldsa.PrivateKey, keyID string) string {
	tb.Helper()
	return jwksToBase64URL(tb, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{newMLDSA87JWK(priv, keyID)}})
}

// TestTwoKeyJWKSURL builds a base64:// JWKS URL containing two
// ML-DSA-87 keys with the provided key IDs. If useSigOnSecond is true,
// the second key is marked use="sig" so KeyService default selection
// prefers it. Use this helper when a test needs to prove that
// `signing_key_id` overrides the default-selection heuristics (use:sig
// preference, first-key fallback).
func TestTwoKeyJWKSURL(tb testing.TB, kid1, kid2 string, useSigOnSecond bool) string {
	tb.Helper()

	priv1, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(tb, err)
	key1 := jose.JSONWebKey{Key: priv1, KeyID: kid1, Algorithm: string(jose.MLDSA87)}

	priv2, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(tb, err)
	key2 := jose.JSONWebKey{Key: priv2, KeyID: kid2, Algorithm: string(jose.MLDSA87)}
	if useSigOnSecond {
		key2.Use = "sig"
	}

	return jwksToBase64URL(tb, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key1, key2}})
}

func newMLDSA87JWK(priv *mldsa.PrivateKey, keyID string) jose.JSONWebKey {
	return jose.JSONWebKey{
		Key:       priv,
		KeyID:     keyID,
		Algorithm: string(jose.MLDSA87),
		Use:       "sig",
	}
}

func jwksToBase64URL(tb testing.TB, keySet jose.JSONWebKeySet) string {
	tb.Helper()

	data, err := json.Marshal(keySet)
	require.NoError(tb, err)

	return "base64://" + base64.StdEncoding.EncodeToString(data)
}
