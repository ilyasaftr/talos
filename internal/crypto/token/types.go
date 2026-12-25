package token

import (
	"context"
	"crypto"
	"time"
)

// Algorithm represents a token signing algorithm
type Algorithm string

// Token algorithm constants
const (
	// AlgorithmJWT is the only derived-token algorithm: a JWT signed
	// with ML-DSA-87 (self-contained, signed).
	AlgorithmJWT Algorithm = "jwt"
)

// TokenType represents the type of token.
// Note: Named TokenType (not Type) for clarity when used outside this package.
//
//nolint:revive // Intentional naming for external clarity
type TokenType string

// Token type constants
const (
	TokenTypeIssued  TokenType = "issued"  // Long-lived, stored in DB
	TokenTypeDerived TokenType = "derived" // Short-lived, derived from issued key
)

// Claims represents the claims embedded in a token. It marshals to the
// JWT claim JSON directly (see claims_token.go).
//
// IMPORTANT: Network ID (NID) is stored in claims for defense-in-depth validation.
// The context-derived NID (from hostname middleware) remains the source of truth.
// Token verification validates that claim NID matches context NID to prevent
// cross-tenant token usage.
type Claims struct {
	// Standard claims
	tokenID   string    // jti - unique token ID (UUID)
	subject   string    // sub - actor ID
	issuer    string    // iss - issuer (e.g., "talos-service")
	audience  []string  // aud - intended audience
	issuedAt  time.Time // iat - issued at
	expiresAt time.Time // exp - expiration time
	notBefore time.Time // nbf - not before

	// Custom claims
	tokenType    TokenType        // Type of token (issued or derived)
	keyID        string           // API key ID (maps to 'akid' claim in JWT; distinct from JWT header 'kid' which identifies the signing key)
	parentID     string           // Parent token ID (for session tokens)
	actorID      string           // Actor identifier
	networkID    string           // Network ID (for cross-tenant isolation)
	scopes       []string         // Permissions/scopes
	metadata     map[string]any   // Arbitrary metadata (supports strings, arrays, nested objects)
	visibility   string           // Key visibility ("public" or "secret")
	allowedCidrs []string         // Allowed CIDR ranges (inherited from parent key for IP restriction)
	policies     []map[string]any // Per-organization permission policies ("pol" claim); never flattened
	rateLimit    *RateLimit       // Sealed parent rate-limit policy ("rl" claim)
	customClaims map[string]any   // User-defined top-level JWT claims (cannot override reserved names)
}

// RateLimit is the parent key's rate-limit policy sealed into a derived
// token's rl claim at derivation time. Verification enforces it against
// the parent key's shared counter, so derived tokens cannot bypass the
// parent budget. The policy is immutable for the token's lifetime: later
// parent policy changes or revocation do not alter it (stateless model).
type RateLimit struct {
	Quota         int64 `json:"quota"`
	WindowSeconds int64 `json:"window_seconds"`
}

// Valid reports whether the sealed policy is well-formed. Malformed rl
// claims (quota < 1 or window < 1s) fail verification.
func (r *RateLimit) Valid() bool {
	return r != nil && r.Quota >= 1 && r.WindowSeconds >= 1
}

// NewClaims creates a new empty Claims instance.
func NewClaims() *Claims {
	return &Claims{}
}

// JwtID returns the token ID (jti claim).
func (c *Claims) JwtID() (string, bool) { return c.tokenID, c.tokenID != "" }

// Subject returns the subject (sub claim).
func (c *Claims) Subject() (string, bool) { return c.subject, c.subject != "" }

// Issuer returns the issuer (iss claim).
func (c *Claims) Issuer() (string, bool) { return c.issuer, c.issuer != "" }

// Audience returns the audience (aud claim).
func (c *Claims) Audience() ([]string, bool) { return c.audience, c.audience != nil }

// IssuedAt returns the issued-at time (iat claim).
func (c *Claims) IssuedAt() (time.Time, bool) { return c.issuedAt, !c.issuedAt.IsZero() }

// Expiration returns the expiration time (exp claim).
func (c *Claims) Expiration() (time.Time, bool) { return c.expiresAt, !c.expiresAt.IsZero() }

// NotBefore returns the not-before time (nbf claim).
func (c *Claims) NotBefore() (time.Time, bool) { return c.notBefore, !c.notBefore.IsZero() }

// GetTokenType returns the token type (issued or derived).
func (c *Claims) GetTokenType() TokenType { return c.tokenType }

// GetKeyID returns the API key ID. Falls back to subject if not set,
// since session tokens encode the key ID as the JWT subject.
func (c *Claims) GetKeyID() string {
	if c.keyID != "" {
		return c.keyID
	}
	return c.subject
}

// GetParentID returns the parent token ID (for session tokens). Falls back
// to subject if not set, since session tokens encode the parent key ID as the JWT subject.
func (c *Claims) GetParentID() string {
	if c.parentID != "" {
		return c.parentID
	}
	return c.subject
}

// GetActorID returns the actor identifier.
func (c *Claims) GetActorID() string { return c.actorID }

// GetScopes returns the token scopes.
func (c *Claims) GetScopes() []string { return c.scopes }

// GetMetadata returns the token metadata.
func (c *Claims) GetMetadata() map[string]any { return c.metadata }

// GetVisibility returns the key visibility ("public" or "secret").
func (c *Claims) GetVisibility() string { return c.visibility }

// SetVisibility sets the key visibility.
func (c *Claims) SetVisibility(v string) { c.visibility = v }

// GetNetworkID returns the network ID.
func (c *Claims) GetNetworkID() string { return c.networkID }

// SetTokenID sets the token ID (jti claim).
func (c *Claims) SetTokenID(v string) { c.tokenID = v }

// SetSubject sets the subject (sub claim).
func (c *Claims) SetSubject(v string) { c.subject = v }

// SetIssuer sets the issuer (iss claim).
func (c *Claims) SetIssuer(v string) { c.issuer = v }

// SetAudience sets the audience (aud claim).
func (c *Claims) SetAudience(v []string) { c.audience = v }

// SetIssuedAt sets the issued-at time (iat claim).
func (c *Claims) SetIssuedAt(v time.Time) { c.issuedAt = v }

// SetExpiration sets the expiration time (exp claim).
func (c *Claims) SetExpiration(v time.Time) { c.expiresAt = v }

// SetNotBefore sets the not-before time (nbf claim).
func (c *Claims) SetNotBefore(v time.Time) { c.notBefore = v }

// SetTokenType sets the token type.
func (c *Claims) SetTokenType(v TokenType) { c.tokenType = v }

// SetKeyID sets the API key ID.
func (c *Claims) SetKeyID(v string) { c.keyID = v }

// SetParentID sets the parent token ID.
func (c *Claims) SetParentID(v string) { c.parentID = v }

// SetActorID sets the actor identifier.
func (c *Claims) SetActorID(v string) { c.actorID = v }

// SetNetworkID sets the network ID.
func (c *Claims) SetNetworkID(v string) { c.networkID = v }

// SetScopes sets the token scopes.
func (c *Claims) SetScopes(v []string) { c.scopes = v }

// SetMetadata sets the token metadata.
func (c *Claims) SetMetadata(v map[string]any) { c.metadata = v }

// GetAllowedCidrs returns the allowed CIDR ranges.
func (c *Claims) GetAllowedCidrs() []string { return c.allowedCidrs }

// SetAllowedCidrs sets the allowed CIDR ranges.
func (c *Claims) SetAllowedCidrs(v []string) { c.allowedCidrs = v }

// GetCustomClaims returns the user-defined top-level JWT claims.
func (c *Claims) GetCustomClaims() map[string]any { return c.customClaims }

// SetCustomClaims sets user-defined claims that appear as top-level JWT fields.
func (c *Claims) SetCustomClaims(v map[string]any) { c.customClaims = v }

// Signer is the interface that all token algorithms must implement.
// Verification is handled by VerifyJWTWithKeySetAndIssuer, which
// validates issuer and uses key sets.
type Signer interface {
	// Algorithm returns the algorithm identifier
	Algorithm() Algorithm

	// Sign creates a token with the given claims
	Sign(ctx context.Context, _ *Claims) (string, error)

	// PublicKey returns the public key for this signer (for JWKS)
	PublicKey() (crypto.PublicKey, error)

	// KeyID returns the key identifier
	KeyID() string
}

// reviewed - @aeneasr - 2026-03-26

// GetPolicies returns the per-organization policy blocks ("pol" claim).
func (c *Claims) GetPolicies() []map[string]any { return c.policies }

// SetPolicies sets the per-organization policy blocks.
func (c *Claims) SetPolicies(v []map[string]any) { c.policies = v }

// GetRateLimit returns the sealed rate-limit policy, or nil when the
// parent key had no policy (or the token predates sealing).
func (c *Claims) GetRateLimit() *RateLimit { return c.rateLimit }

// SetRateLimit seals the parent rate-limit policy into the claims.
func (c *Claims) SetRateLimit(v *RateLimit) { c.rateLimit = v }
