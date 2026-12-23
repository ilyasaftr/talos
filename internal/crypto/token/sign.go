package token

import (
	"context"
	"fmt"

	"github.com/cockroachdb/errors"

	"github.com/ory/talos/internal/errdef"
)

// SignDerivedTokenParams groups the parameters required for signing a
// derived token. Derived tokens are ML-DSA-87 JWTs only.
type SignDerivedTokenParams struct {
	Algorithm  string // "jwt" (the only derived-token algorithm)
	Claims     *Claims
	KID        string // JWK key ID
	PrivateKey any    // ML-DSA-87 *mldsa.PrivateKey
}

// SignDerivedToken signs a derived JWT. Any algorithm other than "jwt"
// is rejected: macaroons and classical JWT algorithms do not exist.
func SignDerivedToken(ctx context.Context, p SignDerivedTokenParams) (string, error) {
	if p.Algorithm != string(AlgorithmJWT) {
		return "", errdef.BadRequest(fmt.Sprintf("unsupported algorithm: %s", p.Algorithm))
	}
	jwtSigner, err := NewJWTSigner(p.PrivateKey, p.KID)
	if err != nil {
		return "", errdef.InternalError("create JWT signer").WithWrap(errors.WithStack(err))
	}
	tokenString, err := jwtSigner.Sign(ctx, p.Claims)
	if err != nil {
		return "", errdef.InternalError("sign JWT token").WithWrap(errors.WithStack(err))
	}
	return tokenString, nil
}
