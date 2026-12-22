// Package crypto implements Talos credential formats and signing.
package crypto

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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
// security control: the full token is stored only as a SHA-256 hash
// and verification looks the hash up, so knowing a key_id (which is
// public in inventory APIs) does not let anyone construct a token.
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
	// SecretHash is the SHA-256 hex digest of the full token; it is
	// the only token material persisted and the verification lookup key.
	SecretHash string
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

// HashAPIKeySecret returns the SHA-256 hex digest stored for a token.
func HashAPIKeySecret(fullKey string) string {
	sum := sha256.Sum256([]byte(fullKey))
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
// secret hash to persist.
func GenerateAPIKey(ctx context.Context, prefix string) (fullKey, keyID, secretHash string, err error) {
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
	secretHash = HashAPIKeySecret(fullKey)
	span.SetAttributes(attribute.String("key_id", keyID), attribute.Int("key_length", len(fullKey)))
	return fullKey, keyID, secretHash, nil
}

// ParseAPIKey parses and checksum-validates an issued token. A token
// with a bad checksum is rejected here, before any database lookup.
func ParseAPIKey(key string) (*KeyComponents, error) {
	matches := apiKeyRegex.FindStringSubmatch(key)
	if matches == nil {
		return nil, errors.New("invalid API key format: expected <prefix>_<40 base62 chars><6 base62 checksum chars>")
	}
	prefix, tail := matches[1], matches[2]
	body, checksum := tail[:TokenBodyLength], tail[TokenBodyLength:]
	if ComputeTokenChecksum(prefix, body) != checksum {
		return nil, errors.New("invalid API key checksum")
	}
	return &KeyComponents{
		TokenPrefix: prefix,
		Body:        body,
		Checksum:    checksum,
		SecretHash:  HashAPIKeySecret(key),
	}, nil
}
