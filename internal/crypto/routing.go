package crypto

import (
	"crypto/sha512"
	"encoding/hex"
	"regexp"
	"strings"
)

// jwtRegex validates JWT format: header.payload.signature (3 base64url segments)
var jwtRegex = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// CredentialType identifies the type of credential.
type CredentialType string

// Credential types recognized by RouteCredential.
const (
	CredentialTypeIssued          CredentialType = "issued"
	CredentialTypeImported        CredentialType = "imported"
	CredentialTypeDerivedJWT      CredentialType = "derived_jwt"
	CredentialTypeDerivedMacaroon CredentialType = "derived_macaroon"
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
// macaroonPrefixes lists the allowed macaroon token prefixes; a token
// matching any prefix+"_v1_" is a derived macaroon. The retired v1
// issued format and checksum-invalid issued-shaped tokens route to
// CredentialTypeInvalid so they are rejected everywhere instead of
// falling through to the imported-key path.
func RouteCredential(credential string, macaroonPrefixes []string) CredentialRoute {
	if jwtRegex.MatchString(credential) {
		return CredentialRoute{Type: CredentialTypeDerivedJWT}
	}
	for _, p := range macaroonPrefixes {
		if strings.HasPrefix(credential, p+"_v1_") {
			return CredentialRoute{Type: CredentialTypeDerivedMacaroon}
		}
	}
	if IsLegacyAPIKeyFormat(credential) {
		return CredentialRoute{Type: CredentialTypeInvalid}
	}
	if HasIssuedTokenShape(credential) {
		if _, err := ParseAPIKey(credential); err != nil {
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
// for an imported key using SHA512/256.
func HashImportedAPIKey(rawKey string, nid string) string {
	h := sha512.New512_256()
	h.Write([]byte(nid))
	h.Write([]byte{0})
	h.Write([]byte(rawKey))
	return hex.EncodeToString(h.Sum(nil))
}
