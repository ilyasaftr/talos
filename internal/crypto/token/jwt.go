// Package token provides JWT and macaroon token signing and verification.
package token

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"encoding/json"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/go-jose/go-jose/v4"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ory/talos/internal/tracing"

	"github.com/ory/x/otelx"
)

// Derived JWTs are ML-DSA-44 only (FIPS 204, JOSE alg "ML-DSA-44", AKP
// JWK per RFC 9964). The previous Ed25519/RSA signing via lestrrat jwx
// v3 was removed in the PQ Phase 1 pass: both are Shor-broken, and dev
// phase has no compatibility window for old derived tokens (they are
// short-lived and re-derive from the root key). go-jose v4 provides the
// AKP JWK and JWS implementation over crypto/mldsa.

// verifyJWTWithKeySet verifies an ML-DSA-44 JWT against a JWK key set
// and returns claims. clockSkew is applied as leeway to the nbf ("not
// before") and iat claims only, matching the macaroon verification
// path: minor clock drift between the issuing node and the verifying
// node must not cause spurious "not yet valid" rejections on a
// multi-node deployment. exp is checked strictly — the skew is
// deliberately not extended to expiry, because doing so would keep
// short-lived tokens valid for minutes past their configured TTL.
func verifyJWTWithKeySet(ctx context.Context, tokenString string, keySet jose.JSONWebKeySet, clockSkew time.Duration) (claims *Claims, err error) {
	_, span := tracing.StartWithoutNID(ctx, "jwt.VerifyWithKeySet")
	defer otelx.End(span, &err)

	// The allowlist is exactly one algorithm: an EdDSA/RS256/HS256 (or
	// ML-DSA-65/87) header is rejected before any key is consulted.
	parsed, err := jose.ParseSignedCompact(tokenString, []jose.SignatureAlgorithm{jose.MLDSA44})
	if err != nil {
		return nil, errors.Wrap(err, "parse JWT token")
	}
	if len(parsed.Signatures) != 1 {
		return nil, errors.New("JWT must have exactly one signature")
	}

	candidates := keySet.Keys
	if kid := parsed.Signatures[0].Header.KeyID; kid != "" {
		candidates = keySet.Key(kid)
		if len(candidates) == 0 {
			return nil, errors.Errorf("no signing key with kid %q", kid)
		}
	}

	var payload []byte
	var verifyErr error
	for _, key := range candidates {
		// Only ML-DSA-44 keys may verify, whatever the JWK claims.
		if !isMLDSA44Key(key.Key) {
			continue
		}
		payload, verifyErr = parsed.Verify(key.Public().Key)
		if verifyErr == nil {
			break
		}
	}
	if payload == nil {
		if verifyErr != nil {
			return nil, errors.Wrap(verifyErr, "verify JWT signature")
		}
		return nil, errors.New("no ML-DSA-44 signing key available")
	}

	claims = &Claims{}
	if err := json.Unmarshal(payload, claims); err != nil {
		return nil, errors.Wrap(err, "unmarshal JWT claims")
	}

	now := time.Now().UTC()
	if !claims.expiresAt.IsZero() && now.After(claims.expiresAt) {
		return nil, errors.New("token expired")
	}
	if !claims.notBefore.IsZero() && now.Add(clockSkew).Before(claims.notBefore) {
		return nil, errors.New("token not yet valid")
	}
	if !claims.issuedAt.IsZero() && claims.issuedAt.After(now.Add(clockSkew)) {
		return nil, errors.New("token issued in the future")
	}

	span.SetAttributes(
		attribute.String("token_type", string(claims.tokenType)),
	)

	return claims, nil
}

// VerifyJWTWithKeySetAndIssuer verifies a JWT token against a JWK key set, validates issuer, and returns claims.
// allowedIssuers is the list of accepted issuer URLs (current + retired).
// clockSkew is the tolerance applied to nbf/iat (see verifyJWTWithKeySet).
func VerifyJWTWithKeySetAndIssuer(ctx context.Context, tokenString string, keySet jose.JSONWebKeySet, allowedIssuers []string, clockSkew time.Duration) (claims *Claims, err error) {
	_, span := tracing.StartWithoutNID(ctx, "jwt.VerifyWithKeySetAndIssuer")
	defer otelx.End(span, &err)

	claims, err = verifyJWTWithKeySet(ctx, tokenString, keySet, clockSkew)
	if err != nil {
		return nil, err
	}

	if err = matchIssuer(claims, allowedIssuers, span); err != nil {
		return nil, err
	}

	return claims, nil
}

// isMLDSA44Key reports whether key is an ML-DSA-44 public or private key.
func isMLDSA44Key(key any) bool {
	switch k := key.(type) {
	case *mldsa.PublicKey:
		return k != nil && k.Parameters() == mldsa.MLDSA44()
	case *mldsa.PrivateKey:
		return k != nil && k.PublicKey().Parameters() == mldsa.MLDSA44()
	default:
		return false
	}
}

// JWTAlgorithmMLDSA44 is the only derived-JWT signing algorithm.
const JWTAlgorithmMLDSA44 = "ML-DSA-44"

// JWTSigner signs derived JWTs with an ML-DSA-44 private key.
type JWTSigner struct {
	privateKey *mldsa.PrivateKey
	kid        string
}

// NewJWTSigner creates a JWT signer. privateKey must be an ML-DSA-44
// *mldsa.PrivateKey; anything else (Ed25519, RSA, ML-DSA-65/87) is
// rejected so a stale signing-keys config fails loudly at derive time
// instead of minting a classical token.
func NewJWTSigner(privateKey any, kid string) (*JWTSigner, error) {
	priv, ok := privateKey.(*mldsa.PrivateKey)
	if !ok || !isMLDSA44Key(priv) {
		return nil, errors.Errorf("unsupported private key type %T (want ML-DSA-44 *mldsa.PrivateKey)", privateKey)
	}
	return &JWTSigner{privateKey: priv, kid: kid}, nil
}

// Algorithm returns the algorithm identifier.
func (s *JWTSigner) Algorithm() Algorithm {
	return AlgorithmJWT
}

// Sign creates a JWT token with the given claims.
func (s *JWTSigner) Sign(ctx context.Context, claims *Claims) (tokenString string, err error) {
	_, span := tracing.StartWithoutNID(
		ctx, "jwt.Sign",
		attribute.String("algorithm", JWTAlgorithmMLDSA44),
		attribute.String("token_type", string(claims.tokenType)),
	)
	defer otelx.End(span, &err)

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", errors.Wrap(err, "marshal claims")
	}

	signer, err := jose.NewSigner(
		jose.SigningKey{
			Algorithm: jose.MLDSA44,
			Key: jose.JSONWebKey{
				Key:       s.privateKey,
				KeyID:     s.kid,
				Algorithm: JWTAlgorithmMLDSA44,
				Use:       "sig",
			},
		},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return "", errors.Wrap(err, "create ML-DSA-44 signer")
	}

	signed, err := signer.Sign(payload)
	if err != nil {
		return "", errors.Wrap(err, "sign JWT token")
	}
	return signed.CompactSerialize()
}

// PublicKey returns the public key for this signer.
func (s *JWTSigner) PublicKey() (crypto.PublicKey, error) {
	return s.privateKey.PublicKey(), nil
}

// KeyID returns the key identifier.
func (s *JWTSigner) KeyID() string {
	return s.kid
}
