// Package verifier provides token verification functionality using KeyService.
package verifier

import (
	"context"
	"time"

	"github.com/cockroachdb/errors"

	internalcrypto "github.com/ory/talos/internal/crypto"
	"github.com/ory/talos/internal/crypto/token"
	"github.com/ory/talos/internal/errdef"
)

// Verifier handles derived JWT verification using KeyService key
// material.
type Verifier struct {
	keyService *internalcrypto.KeyService
}

// NewVerifier creates a new Verifier.
func NewVerifier(keyService *internalcrypto.KeyService) *Verifier {
	return &Verifier{
		keyService: keyService,
	}
}

// VerifyJWT verifies a JWT token using keys from KeyService and validates issuer.
// allowedIssuers is the list of accepted issuer URLs (current + retired).
// clockSkew is the tolerance applied to time-based claims (exp, nbf, iat).
func (v *Verifier) VerifyJWT(ctx context.Context, tokenString string, allowedIssuers []string, clockSkew time.Duration) (*token.Claims, error) {
	keySet, err := v.keyService.ListActiveSigningKeys(ctx)
	if err != nil {
		return nil, errdef.ErrServiceUnavailable().WithReasonf("get signing keys").WithWrap(errors.WithStack(err))
	}

	if len(keySet.Keys) == 0 {
		return nil, errdef.ErrServiceUnavailable().WithReasonf("no active signing keys available")
	}

	return token.VerifyJWTWithKeySetAndIssuer(ctx, tokenString, keySet, allowedIssuers, clockSkew)
}
