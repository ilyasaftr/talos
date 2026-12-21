// Package jwkgen generates JSON Web Keys for signing and HMAC secrets.
// It produces keys in the canonical format expected by talos: each key includes
// a key ID derived from the RFC 7638 JWK thumbprint, the "sig" usage, and the
// correct algorithm.
//
// This package is safe to import from other services (e.g. backoffice) that
// need to generate keys in the same format talos consumes.
package jwkgen

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/go-jose/go-jose/v4"
	"github.com/gofrs/uuid"
)

// GenerateSigningKeyJWKS generates a new ML-DSA-44 signing key and
// returns it as a JWKS JSON string containing the private key material
// (AKP JWK per RFC 9964), along with the assigned key ID. The key
// includes the "sig" usage, the "ML-DSA-44" algorithm, and the
// returned key ID.
//
// Derived JWTs are ML-DSA-44 only since the PQ Phase 1 pass, so alg
// must be empty or "ML-DSA-44"; EdDSA/RS256 generation was removed.
//
// If kid is empty, the key ID is derived from the key's RFC 7638 JWK
// thumbprint (SHA-256, base64url without padding; for AKP keys the
// thumbprint input is {"alg","kty","pub"} per RFC 9964), so any
// standards-compliant consumer can recompute it. If kid is non-empty,
// it is used verbatim with no format validation, matching talos's
// lookup rules.
func GenerateSigningKeyJWKS(alg, kid string) (jwks, assignedKid string, err error) {
	if alg != "" && alg != string(jose.MLDSA44) {
		return "", "", errors.Errorf("unsupported signing algorithm: %s (must be ML-DSA-44)", alg)
	}

	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return "", "", errors.Wrap(err, "generate ML-DSA-44 key pair")
	}

	key := jose.JSONWebKey{
		Key:       priv,
		Algorithm: string(jose.MLDSA44),
		Use:       "sig",
	}

	finalKid := kid
	if finalKid == "" {
		tp, err := key.Thumbprint(crypto.SHA256)
		if err != nil {
			return "", "", errors.Wrap(err, "compute thumbprint key ID")
		}
		finalKid = base64.RawURLEncoding.EncodeToString(tp)
	}
	key.KeyID = finalKid

	data, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}})
	if err != nil {
		return "", "", errors.Wrap(err, "marshal JWKS")
	}

	withCreatedAt, err := injectCreatedAt(string(data), time.Now().UTC())
	if err != nil {
		return "", "", err
	}
	return withCreatedAt, finalKid, nil
}

// ExtractSigningKeyID returns the "kid" of the first key in a JWKS JSON
// string. It lets callers recover the kid assigned by GenerateSigningKeyJWKS
// without reimplementing JWKS parsing.
func ExtractSigningKeyID(jwksJSON string) (string, error) {
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal([]byte(jwksJSON), &jwks); err != nil {
		return "", errors.Wrap(err, "parse JWKS JSON")
	}
	if len(jwks.Keys) == 0 {
		return "", errors.New("JWKS contains no keys")
	}
	return jwks.Keys[0].Kid, nil
}

// HMACSecret is the JSON-serializable format for HMAC secrets stored in
// project revisions. It wraps the raw secret string with an ID and timestamp.
type HMACSecret struct {
	ID        string `json:"id"`
	Secret    string `json:"secret"`
	CreatedAt string `json:"created_at"`
}

// GenerateHMACSecret generates a new HMAC secret with a UUID identifier
// and 32 random bytes (256 bits), base64url-encoded without padding.
// The previous 32-character alphanumeric secret carried only ~165 bits;
// the HMAC secret seeds API-key checksums, macaroons, and pagination
// keys, so it gets full 256-bit entropy (128 bits against Grover).
func GenerateHMACSecret() HMACSecret {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		// crypto/rand failure is unrecoverable; a weak secret must
		// never be issued silently.
		panic(errors.Wrap(err, "generate HMAC secret"))
	}
	return HMACSecret{
		ID:        uuid.Must(uuid.NewV4()).String(),
		Secret:    base64.RawURLEncoding.EncodeToString(raw),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

// injectCreatedAt adds a created_at timestamp to each key in a JWKS JSON string.
func injectCreatedAt(jwksJSON string, createdAt time.Time) (string, error) {
	var jwks struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal([]byte(jwksJSON), &jwks); err != nil {
		return "", errors.Wrap(err, "parse JWKS JSON")
	}

	ts := createdAt.UTC().Format(time.RFC3339)
	for i := range jwks.Keys {
		jwks.Keys[i]["created_at"] = ts
	}

	raw, err := json.Marshal(jwks)
	if err != nil {
		return "", errors.Wrap(err, "marshal JWKS JSON")
	}
	return string(raw), nil
}
