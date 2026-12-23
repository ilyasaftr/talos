package crypto

import (
	"crypto/sha512"
	"encoding/hex"
	"regexp"
	"strings"
)

// jwtRegex validates JWT format: header.payload.signature (3 base64url segments)
var jwtRegex = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// retiredDerivedTokenRegex matches the deleted macaroon shape
// (mc_v1_<base64url>). It exists only to reject those tokens
// explicitly instead of treating them as imported keys.
var retiredDerivedTokenRegex = regexp.MustCompile(`^mc(_[a-z0-9]+)?_v1_[A-Za-z0-9_-]*$`)

// CredentialType identifies the type of credential.
type CredentialType string

// Credential types recognized by RouteCredential.
const (
	CredentialTypeIssued     CredentialType = "issued"
	CredentialTypeImported   CredentialType = "imported"
	CredentialTypeDerivedJWT CredentialType = "derived_jwt"
	// CredentialTypeInvalid is a credential that claims to be an
	// issued token (current shape with a bad checksum, a klawu_*
	// prefix that does not parse, or the retired v1 format) but is
	// not valid. It is never treated as an imported key.
	CredentialTypeInvalid CredentialType = "invalid"
)

// CredentialRoute contains routing information for a credential.
type CredentialRoute struct {
	Type CredentialType
}

// RouteCredential determines how to route a credential for verification.
//
// The retired v1 issued format and checksum-invalid issued-shaped
// tokens route to CredentialTypeInvalid so they are rejected everywhere
// instead of falling through to the imported-key path. Derived tokens
// are JWTs only; there is no macaroon format.
func RouteCredential(credential string) CredentialRoute {
	if jwtRegex.MatchString(credential) {
		return CredentialRoute{Type: CredentialTypeDerivedJWT}
	}
	if IsLegacyAPIKeyFormat(credential) || retiredDerivedTokenRegex.MatchString(credential) {
		return CredentialRoute{Type: CredentialTypeInvalid}
	}
	if HasIssuedTokenShape(credential) {
		if _, err := parseIssuedTokenShape(credential); err != nil {
			return CredentialRoute{Type: CredentialTypeInvalid}
		}
		return CredentialRoute{Type: CredentialTypeIssued}
	}
	if strings.HasPrefix(credential, "klawu_") {
		// Claims to be a Klawu issued token but does not parse.
		return CredentialRoute{Type: CredentialTypeInvalid}
	}
	return CredentialRoute{Type: CredentialTypeImported}
}

// HashImportedAPIKey generates a deterministic, tenant-scoped key ID
// for an imported key using full SHA-512. The digest is the imported
// key's stored identifier, so it carries the full 512-bit output.
func HashImportedAPIKey(rawKey string, nid string) string {
	h := sha512.New()
	h.Write([]byte(nid))
	h.Write([]byte{0})
	h.Write([]byte(rawKey))
	return hex.EncodeToString(h.Sum(nil))
}
