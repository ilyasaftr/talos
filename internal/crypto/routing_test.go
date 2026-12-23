package crypto

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRouteCredential(t *testing.T) {
	t.Parallel()

	userKey, _, _, err := GenerateAPIKey(t.Context(), "klawu_uat", testHMACSecret)
	require.NoError(t, err)
	accountKey, _, _, err := GenerateAPIKey(t.Context(), "klawu_oat", testHMACSecret)
	require.NoError(t, err)

	// Checksum-invalid variant of a real token.
	repl := byte('A')
	if userKey[len(userKey)-1] == 'A' {
		repl = 'B'
	}
	badChecksum := userKey[:len(userKey)-1] + string(repl)

	tests := []struct {
		name       string
		credential string
		want       CredentialType
	}{
		{"user token", userKey, CredentialTypeIssued},
		{"account token", accountKey, CredentialTypeIssued},
		{"bad checksum", badChecksum, CredentialTypeInvalid},
		{"legacy v1 token", "talos_v1_Qixc9eno7AsY9gYxGU2tAFZf36gyPhnx2nNUpNvqexZun1jq7raV7c8VkrhyqPZR_AbC3XyZ789", CredentialTypeInvalid},
		{"malformed klawu token", "klawu_uat_short", CredentialTypeInvalid},
		{"klawu prefix garbage", "klawu_whatever", CredentialTypeInvalid},
		{"jwt", "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxIn0.signaturepart", CredentialTypeDerivedJWT},
		{"former macaroon shape", "mc_v1_AgETaHR0cHM6Ly9leGFtcGxlLmNvbQ", CredentialTypeInvalid},
		{"imported", "sk_live_external_credential_123", CredentialTypeImported},
		{"empty", "", CredentialTypeImported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			route := RouteCredential(tt.credential)
			assert.Equal(t, tt.want, route.Type)
		})
	}

	// A v1-shaped token is never derived or imported; it routes to
	// invalid.
	route := RouteCredential("unknown_v1_" + strings.Repeat("a", 30) + "_" + strings.Repeat("b", 12))
	assert.Equal(t, CredentialTypeInvalid, route.Type)
}
