// Package pagination provides cursor-based pagination utilities.
package pagination

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/cockroachdb/errors"
)

// Cursor represents a pagination cursor containing the last seen ID
// for stable, efficient cursor-based pagination using primary key.
type Cursor struct {
	// ID is the unique identifier of the last item (primary key).
	ID string `json:"id"`
	// NID is the network ID that issued this cursor.
	// Tokens are valid only in the same network context.
	NID string `json:"nid"`
}

// cursorVersion prefixes every encoded cursor. Version 2 is
// AES-256-GCM; the previous XChaCha20-Poly1305 format is rejected.
const cursorVersion = 0x02

// cursorAAD binds the ciphertext to its purpose: even if the encryption
// key is reused in another context, ciphertexts from that context are
// rejected as page tokens and vice versa.
const cursorAAD = "talos/pagination/v2/cursor"

// cursorTTL bounds how long a page token stays valid. Page tokens are
// for resuming a list walk, not for persistence.
const cursorTTL = time.Hour

type cursorPayload struct {
	ID        string    `json:"id"`
	NID       string    `json:"nid"`
	ExpiresAt time.Time `json:"exp"`
}

// EncodeCursor encrypts an (id, nid) pair into an opaque page token
// that callers can pass back to resume a list. The token is
// base64url(version || nonce || AES-256-GCM ciphertext). Returns an
// empty token when id is empty (terminal page) and an error when nid
// is empty.
func EncodeCursor(key [32]byte, id, nid string) (string, error) {
	if id == "" {
		return "", nil
	}
	if nid == "" {
		return "", errors.Errorf("pagination network ID not configured")
	}
	raw, err := json.Marshal(cursorPayload{
		ID:        id,
		NID:       nid,
		ExpiresAt: time.Now().UTC().Add(cursorTTL),
	})
	if err != nil {
		return "", errors.Wrap(err, "marshal pagination cursor")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", errors.Wrap(err, "generate pagination cursor nonce")
	}
	sealed := gcm.Seal(nil, nonce, raw, []byte(cursorAAD))
	token := make([]byte, 0, 1+len(nonce)+len(sealed))
	token = append(token, cursorVersion)
	token = append(token, nonce...)
	token = append(token, sealed...)
	return base64.RawURLEncoding.EncodeToString(token), nil
}

// DecodeCursor decrypts a page token by trying each key in order, which
// supports graceful key rotation: put the current key first and keep
// retired keys until their tokens age out. Returns (nil, nil) for an
// empty token, the decoded cursor if any key succeeds and the token
// has not expired, or an error if all fail.
func DecodeCursor(keys [][32]byte, pageToken string) (*Cursor, error) {
	if pageToken == "" {
		return nil, nil
	}
	if len(keys) == 0 {
		return nil, errors.Errorf("pagination encryption keys not configured")
	}
	raw, err := base64.RawURLEncoding.DecodeString(pageToken)
	if err != nil || len(raw) < 1 || raw[0] != cursorVersion {
		return nil, errors.Errorf("invalid pagination token")
	}
	raw = raw[1:]
	for _, key := range keys {
		gcm, err := newGCM(key)
		if err != nil {
			return nil, err
		}
		if len(raw) < gcm.NonceSize() {
			break
		}
		plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(cursorAAD))
		if err != nil {
			continue
		}
		var payload cursorPayload
		if err := json.Unmarshal(plain, &payload); err != nil {
			return nil, errors.Errorf("invalid pagination token")
		}
		if payload.ID == "" || payload.NID == "" {
			return nil, errors.Errorf("invalid pagination token")
		}
		if time.Now().UTC().After(payload.ExpiresAt) {
			return nil, errors.Errorf("page token expired, do not persist page tokens")
		}
		return &Cursor{ID: payload.ID, NID: payload.NID}, nil
	}
	return nil, errors.Errorf("invalid pagination token")
}

func newGCM(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, errors.Wrap(err, "create AES-256 cipher")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "create AES-256-GCM AEAD")
	}
	return gcm, nil
}

// ValidatePageSize clamps a caller-supplied page size to the server bounds:
// non-positive values become the default (50) and values above the cap become
// the maximum (1000). Callers should use the returned value rather than the
// original input.
func ValidatePageSize(pageSize int32) int32 {
	const (
		defaultPageSize = 50
		maxPageSize     = 1000
	)

	if pageSize <= 0 {
		return defaultPageSize
	}
	if pageSize > maxPageSize {
		return maxPageSize
	}

	return pageSize
}
