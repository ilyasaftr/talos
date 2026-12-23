// Package crypto implements Talos credential formats and signing.
package crypto

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"hash/crc32"
	"regexp"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/gofrs/uuid"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ory/talos/internal/tracing"

	"github.com/ory/x/otelx"
)

const (
	// DefaultClockSkew is the default clock-skew tolerance for
	// derived-token time claims.
	DefaultClockSkew = 5 * time.Minute
	// MaxClockSkew caps configured clock-skew tolerance.
	MaxClockSkew = 600 * time.Second
)

// Issued token format (the only issued format; the pre-2026
// prefix_v1_identifier_checksum format is rejected everywhere):
//
//	klawu_uat_<40 base62 chars><6 base62 checksum chars>
//	klawu_oat_<40 base62 chars><6 base62 checksum chars>
//	klawu_pat_<40 base62 chars><6 base62 checksum chars>
//
// The prefix identifies the token kind (user / organization account /
// generic) and is configurable, but must keep the klawu_* shape in
// Klawu deployments so leak scanners can match it. The body carries
// ~238 bits of entropy from crypto/rand. The checksum is CRC-32
// (IEEE) over "prefix_body", base62-encoded to a fixed 6 characters,
// so secret scanners can validate candidates offline and reject
// false positives without calling Talos. The checksum is not a
// security control: the full token is stored only as a format-v2
// HMAC-SHA-512 checksum (see HashAPIKeySecret) and verification looks
// that checksum up, so knowing a key_id (which is public in inventory
// APIs) does not let anyone construct a token.
const (
	// TokenBodyLength is the number of base62 body characters.
	TokenBodyLength = 40
	// TokenChecksumLength is the number of base62 checksum characters.
	TokenChecksumLength = 6

	base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// apiKeyRegex matches prefix_body+checksum with a fixed total tail.
var apiKeyRegex = regexp.MustCompile(`^([a-z][a-z0-9_]{1,15})_([0-9A-Za-z]{46})$`)

// legacyAPIKeyRegex matches the retired v1 format. It exists only to
// reject those tokens explicitly; there is no legacy parser.
var legacyAPIKeyRegex = regexp.MustCompile(`^[a-zA-Z0-9_]{1,16}_v1_[1-9A-HJ-NP-Za-km-z]{20,}_[1-9A-HJ-NP-Za-km-z]{10,}$`)

// IsLegacyAPIKeyFormat reports whether the credential has the retired
// v1 issued-token shape.
func IsLegacyAPIKeyFormat(credential string) bool {
	return legacyAPIKeyRegex.MatchString(credential)
}

// HasIssuedTokenShape reports whether the credential has the current
// issued-token shape (prefix + 46 base62 chars), regardless of
// checksum validity. Imported keys with this shape are rejected so
// the two credential classes can never be confused.
func HasIssuedTokenShape(credential string) bool {
	return apiKeyRegex.MatchString(credential)
}

// GenerateKeyID generates a new UUID v4 for key identification.
func GenerateKeyID() string {
	return uuid.Must(uuid.NewV4()).String()
}

// KeyComponents holds the parsed components of an issued token.
type KeyComponents struct {
	TokenPrefix string
	Body        string
	Checksum    string
	// SecretHash is the format-v2 HMAC-SHA-512 checksum under the
	// first (current) HMAC secret; it is the only token material
	// persisted and the verification lookup key.
	SecretHash string
	// SecretHashes holds the format-v2 checksum under every supplied
	// HMAC secret, current first then retired, so verification can
	// look up keys issued before a secret rotation.
	SecretHashes []string
}

// ComputeTokenChecksum returns the 6-character base62 CRC-32 checksum
// for a prefix/body pair. Exported so leak-scanner integrations and
// tests can validate the format offline.
func ComputeTokenChecksum(prefix, body string) string {
	sum := crc32.ChecksumIEEE([]byte(prefix + "_" + body))
	out := make([]byte, TokenChecksumLength)
	for i := TokenChecksumLength - 1; i >= 0; i-- {
		out[i] = base62Alphabet[sum%62]
		sum /= 62
	}
	return string(out)
}

// issuedKeyChecksumDomain domain-separates the issued-key checksum key
// derived from the shared HMAC secret.
const issuedKeyChecksumDomain = "talos/issued-key/v2/checksum-key"

// HashAPIKeySecret returns the format-v2 issued-key checksum stored for
// a token: "v2:" followed by the full hex HMAC-SHA-512 tag over the
// token, keyed by a 64-byte HKDF-SHA-512 derivation of the shared HMAC
// secret. The secret never reaches the database, so a database breach
// alone cannot verify candidate tokens offline. The v2 prefix makes
// the stored format self-describing; pre-v2 stored hashes never match
// and those keys must be reissued (dev phase, no compat shim).
func HashAPIKeySecret(fullKey, hmacSecret string) (string, error) {
	if err := validateHMACSecret(hmacSecret); err != nil {
		return "", err
	}
	key, err := deriveKey(hmacSecret, issuedKeyChecksumDomain, 64)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha512.New, key)
	mac.Write([]byte(fullKey))
	return "v2:" + hex.EncodeToString(mac.Sum(nil)), nil
}

// CredentialFingerprint returns the SHA-512 hex digest of a credential.
// It is for non-secret lookup keys (rate-limit buckets) where the raw
// credential must not be retained; it is never stored as token material.
func CredentialFingerprint(credential string) string {
	sum := sha512.Sum512([]byte(credential))
	return hex.EncodeToString(sum[:])
}

func randomBase62(n int) (string, error) {
	out := make([]byte, 0, n)
	buf := make([]byte, n*2)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", errors.Wrap(err, "read random bytes")
		}
		for _, b := range buf {
			// Rejection sampling: 248 is the largest multiple of 62
			// that fits in a byte, keeping the distribution uniform.
			if b >= 248 {
				continue
			}
			out = append(out, base62Alphabet[int(b)%62])
			if len(out) == n {
				break
			}
		}
	}
	return string(out), nil
}

// GenerateAPIKey generates a new issued token for the given prefix.
// It returns the full token (shown once), its public key ID, and the
// format-v2 checksum to persist, keyed by hmacSecret.
func GenerateAPIKey(ctx context.Context, prefix, hmacSecret string) (fullKey, keyID, secretHash string, err error) {
	_, span := tracing.StartWithoutNID(ctx, "crypto.GenerateAPIKey", attribute.String("prefix", prefix))
	defer otelx.End(span, &err)

	if len(prefix) < 2 || len(prefix) > 16 || strings.Contains(prefix, "-") {
		return "", "", "", errors.Errorf("prefix must be 2-16 characters of [a-z0-9_], got %q", prefix)
	}
	body, err := randomBase62(TokenBodyLength)
	if err != nil {
		return "", "", "", err
	}
	fullKey = prefix + "_" + body + ComputeTokenChecksum(prefix, body)
	keyID = GenerateKeyID()
	secretHash, err = HashAPIKeySecret(fullKey, hmacSecret)
	if err != nil {
		return "", "", "", err
	}
	span.SetAttributes(attribute.String("key_id", keyID), attribute.Int("key_length", len(fullKey)))
	return fullKey, keyID, secretHash, nil
}

// parseIssuedTokenShape parses and scanner-checksum-validates an issued
// token without computing its stored checksum. Routing uses it to
// classify credentials before any secret is consulted.
func parseIssuedTokenShape(key string) (*KeyComponents, error) {
	matches := apiKeyRegex.FindStringSubmatch(key)
	if matches == nil {
		return nil, errors.New("invalid API key format: expected <prefix>_<40 base62 chars><6 base62 checksum chars>")
	}
	prefix, tail := matches[1], matches[2]
	body, checksum := tail[:TokenBodyLength], tail[TokenBodyLength:]
	if ComputeTokenChecksum(prefix, body) != checksum {
		return nil, errors.New("invalid API key checksum")
	}
	return &KeyComponents{TokenPrefix: prefix, Body: body, Checksum: checksum}, nil
}

// ParseAPIKey parses and checksum-validates an issued token and computes
// its format-v2 stored checksum under each supplied HMAC secret
// (current first, then retired). A token with a bad scanner checksum is
// rejected here, before any database lookup. At least one secret is
// required: without one there is no stored checksum to look up, and
// failing closed beats falling back to an unkeyed hash.
func ParseAPIKey(key string, hmacSecrets []string) (*KeyComponents, error) {
	components, err := parseIssuedTokenShape(key)
	if err != nil {
		return nil, err
	}
	if len(hmacSecrets) == 0 {
		return nil, errors.New("no HMAC secret configured for issued-key checksum")
	}
	components.SecretHashes = make([]string, len(hmacSecrets))
	for i, secret := range hmacSecrets {
		hash, err := HashAPIKeySecret(key, secret)
		if err != nil {
			return nil, err
		}
		components.SecretHashes[i] = hash
	}
	components.SecretHash = components.SecretHashes[0]
	return components, nil
}
