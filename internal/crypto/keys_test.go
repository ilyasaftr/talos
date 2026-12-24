package crypto

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testHMACSecret = "test-hmac-secret-for-keys-padding-to-the-64-character-minimum-0123456789"

var tokenRegex = regexp.MustCompile(`^klawu_(uat|oat|pat)_[0-9A-Za-z]{46}$`)

func TestGenerateAPIKey_Format(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{"klawu_uat", "klawu_oat", "klawu_pat"} {
		fullKey, keyID, secretHash, err := GenerateAPIKey(t.Context(), prefix, testHMACSecret)
		require.NoError(t, err)
		assert.Regexp(t, tokenRegex, fullKey)
		assert.True(t, strings.HasPrefix(fullKey, prefix+"_"))
		assert.NotEmpty(t, keyID)
		wantHash, err := HashAPIKeySecret(fullKey, testHMACSecret)
		require.NoError(t, err)
		assert.Equal(t, wantHash, secretHash)
		assert.Len(t, secretHash, len("v2:")+128)

		components, err := ParseAPIKey(fullKey, []string{testHMACSecret})
		require.NoError(t, err)
		assert.Equal(t, prefix, components.TokenPrefix)
		assert.Len(t, components.Body, TokenBodyLength)
		assert.Equal(t, ComputeTokenChecksum(prefix, components.Body), components.Checksum)
		assert.Equal(t, secretHash, components.SecretHash)
	}
}

func TestGenerateAPIKey_Unique(t *testing.T) {
	t.Parallel()
	seen := make(map[string]bool)
	for range 100 {
		fullKey, keyID, _, err := GenerateAPIKey(t.Context(), "klawu_uat", testHMACSecret)
		require.NoError(t, err)
		assert.False(t, seen[fullKey], "duplicate token generated")
		assert.False(t, seen[keyID], "duplicate key id generated")
		seen[fullKey] = true
		seen[keyID] = true
	}
}

func TestGenerateAPIKey_InvalidPrefix(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{"", "a", "has-dash", "waytoolongprefix123"} {
		_, _, _, err := GenerateAPIKey(t.Context(), prefix, testHMACSecret)
		assert.Error(t, err, "prefix %q", prefix)
	}
}

func TestParseAPIKey_RejectsBadChecksum(t *testing.T) {
	t.Parallel()
	fullKey, _, _, err := GenerateAPIKey(t.Context(), "klawu_uat", testHMACSecret)
	require.NoError(t, err)

	// Flip the last checksum character.
	repl := byte('A')
	if fullKey[len(fullKey)-1] == 'A' {
		repl = 'B'
	}
	forged := fullKey[:len(fullKey)-1] + string(repl)
	_, err = ParseAPIKey(forged, []string{testHMACSecret})
	require.Error(t, err, "checksum-invalid token must be rejected")

	// Flip a body character: checksum no longer matches.
	body := []byte(fullKey)
	if body[12] == 'A' {
		body[12] = 'B'
	} else {
		body[12] = 'A'
	}
	_, err = ParseAPIKey(string(body), []string{testHMACSecret})
	assert.Error(t, err)
}

func TestParseAPIKey_RejectsLegacyAndMalformed(t *testing.T) {
	t.Parallel()
	legacy := "talos_v1_Qixc9eno7AsY9gYxGU2tAFZf36gyPhnx2nNUpNvqexZun1jq7raV7c8VkrhyqPZR_AbC3XyZ789"
	assert.True(t, IsLegacyAPIKeyFormat(legacy))
	for _, key := range []string{
		legacy,
		"",
		"klawu_uat_",
		"klawu_uat_short",
		"klawu_uat_" + strings.Repeat("a", 45),
		"klawu_uat_" + strings.Repeat("a", 47),
		"klawu_uat_" + strings.Repeat("a", 46), // shape ok, checksum wrong
		"not a token",
	} {
		_, err := ParseAPIKey(key, []string{testHMACSecret})
		assert.Error(t, err, "key %q must be rejected", key)
	}
}

func TestChecksum_OfflineVerifiable(t *testing.T) {
	t.Parallel()
	// Leak scanners validate candidates with only the public algorithm:
	// CRC-32 IEEE over "prefix_body", base62, fixed 6 chars.
	body := strings.Repeat("aB3", 13) + "x"
	assert.Len(t, body, TokenBodyLength)
	checksum := ComputeTokenChecksum("klawu_oat", body)
	assert.Len(t, checksum, TokenChecksumLength)
	components, err := ParseAPIKey("klawu_oat_"+body+checksum, []string{testHMACSecret})
	require.NoError(t, err)
	assert.Equal(t, body, components.Body)
}

func FuzzParseAPIKey(f *testing.F) {
	f.Add("klawu_uat_" + strings.Repeat("a", 46))
	f.Add("talos_v1_Qixc9eno7AsY9gYxGU2tAFZf36gyPhnx2nNUpNvqexZun1jq7raV7c8VkrhyqPZR_AbC3XyZ789")
	f.Add("")
	f.Add("klawu_uat_short")
	f.Fuzz(func(t *testing.T, key string) {
		components, err := ParseAPIKey(key, []string{testHMACSecret})
		if err == nil {
			require.NotNil(t, components)
			assert.Equal(t, ComputeTokenChecksum(components.TokenPrefix, components.Body), components.Checksum)
			wantHash, err := HashAPIKeySecret(key, testHMACSecret)
			require.NoError(t, err)
			assert.Equal(t, wantHash, components.SecretHash)
		}
	})
}
