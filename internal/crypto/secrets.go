package crypto

import (
	"context"
	"crypto/hkdf"
	"crypto/sha512"
	"slices"

	"github.com/cockroachdb/errors"

	talosconfig "github.com/ory/talos/internal/config"
)

// paginationKeyDomain is the domain separator that turns the shared HMAC
// secret into the pagination cursor encryption key. It must never be reused
// for other key derivations.
const paginationKeyDomain = "talos/pagination/v2/cursor-key"

// MinHMACSecretBytes is the minimum accepted HMAC secret length. The
// secret keys the format-v2 issued-key checksum (HMAC-SHA-512) and
// derives the pagination cursor key, so it must carry at least 512
// bits of material (256 bits against Grover), matching the CNSA
// HMAC-SHA-512 64-byte key size. The config schema requires the same
// floor; this enforces it at the crypto layer too, so a secret injected
// past schema validation (env override, direct provider) cannot
// silently weaken every derived key. Generated secrets are 64 random
// bytes, base64url-encoded (86 characters).
const MinHMACSecretBytes = 64

func validateHMACSecret(secret string) error {
	if len(secret) < MinHMACSecretBytes {
		return errors.Errorf("HMAC secret is %d bytes, must be at least %d bytes; rotate secrets.hmac.current", len(secret), MinHMACSecretBytes)
	}
	return nil
}

// ConfigProvider defines configuration methods used by crypto helpers.
type ConfigProvider interface {
	String(ctx context.Context, key talosconfig.Key) string
	Strings(ctx context.Context, key talosconfig.Key) []string
	ActiveRetiredValues(ctx context.Context, key talosconfig.Key) ([]string, error)
}

// HMACSecretsForVerification returns all HMAC secrets (current + retired) for verification.
// Returns an error if the project has no HMAC key configured.
// Returns: [current, ...retired] so that keys signed with a retired secret still verify.
// Retired secrets whose expiry has passed are dropped so a forgotten retired secret
// cannot be used forever.
func HMACSecretsForVerification(ctx context.Context, provider ConfigProvider) ([]string, error) {
	current := provider.String(ctx, talosconfig.KeySecretsHMACCurrent)
	if current == "" {
		return nil, errors.New("project has no HMAC key configured")
	}
	if err := validateHMACSecret(current); err != nil {
		return nil, err
	}

	retired, err := provider.ActiveRetiredValues(ctx, talosconfig.KeySecretsHMACRetired)
	if err != nil {
		return nil, err
	}
	for _, secret := range retired {
		if err := validateHMACSecret(secret); err != nil {
			return nil, errors.Wrap(err, "retired HMAC secret")
		}
	}
	return slices.Concat([]string{current}, retired), nil
}

// HMACSecretForSigning returns the current HMAC secret for signing new keys.
// Returns an error if the project has no HMAC key configured.
func HMACSecretForSigning(ctx context.Context, provider ConfigProvider) (string, error) {
	current := provider.String(ctx, talosconfig.KeySecretsHMACCurrent)
	if current == "" {
		return "", errors.New("project has no HMAC key configured")
	}
	if err := validateHMACSecret(current); err != nil {
		return "", err
	}
	return current, nil
}

// deriveKey derives length bytes from the shared HMAC secret with
// HKDF-SHA-512 under a domain-separating info string. Each purpose
// (issued-key checksum, pagination cursor) uses its own domain so the
// derived keys can never collide or be substituted for one another.
func deriveKey(hmacSecret, domain string, length int) ([]byte, error) {
	key, err := hkdf.Key(sha512.New, []byte(hmacSecret), nil, domain, length)
	if err != nil {
		return nil, errors.Wrap(err, "derive key")
	}
	return key, nil
}

// DerivePaginationKey derives the 32-byte AES-256 pagination cursor
// encryption key from the shared HMAC secret using HKDF-SHA-512 with a
// domain separator, so a single HMAC secret feeds the checksum and
// cursor purposes without collision.
func DerivePaginationKey(hmacSecret string) [32]byte {
	key, err := deriveKey(hmacSecret, paginationKeyDomain, 32)
	if err != nil {
		// HKDF-SHA-512 with a fixed 32-byte output cannot fail for a
		// validated secret; treat it as unrecoverable rather than
		// sealing cursors under a zero key.
		panic(err)
	}
	var out [32]byte
	copy(out[:], key)
	return out
}

// PaginationKeysForVerification returns the pagination cursor keys derived
// from the configured HMAC secrets, in [current, ...retired] order so tokens
// signed with a retired secret still decode during rotation.
func PaginationKeysForVerification(ctx context.Context, provider ConfigProvider) ([][32]byte, error) {
	secrets, err := HMACSecretsForVerification(ctx, provider)
	if err != nil {
		return nil, err
	}
	keys := make([][32]byte, len(secrets))
	for i, s := range secrets {
		keys[i] = DerivePaginationKey(s)
	}
	return keys, nil
}

// reviewed - @aeneasr - 2026-03-26
