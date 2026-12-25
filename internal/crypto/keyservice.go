package crypto

import (
	"context"
	"encoding/json"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/dgraph-io/ristretto/v2"
	"github.com/go-jose/go-jose/v4"
	"github.com/hashicorp/go-retryablehttp"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ory/talos/internal/cnsa"
	"github.com/ory/talos/internal/errdef"
	"github.com/ory/talos/internal/tracing"

	"github.com/ory/x/fetcher"
	"github.com/ory/x/otelx"

	talosconfig "github.com/ory/talos/internal/config"
)

const keyServiceCacheTTL = 15 * time.Minute

// maxJWKSBytes caps a JWKS document loaded from any configured source
// (https, file, or base64) at 1 MiB, matching upstream v26.4.0 size
// limits for URL-loaded JWKS. ML-DSA-87 key sets are a few KiB; anything
// larger is a misconfiguration or a hostile endpoint.
const maxJWKSBytes = 1 << 20

// KeyServiceMetrics is a metrics observer for KeyService.
// Implement and pass to NewKeyService to instrument key loading operations.
// Use NoopKeyServiceMetrics() when metrics are not needed (e.g., tests).
type KeyServiceMetrics interface {
	// RecordKeyLoad records a key load attempt with its result and duration.
	RecordKeyLoad(result string, _ float64)
	// SetKeysLoaded sets the gauge for the number of loaded signing keys.
	SetKeysLoaded(_ float64)
}

type noopKeyServiceMetrics struct{}

func (noopKeyServiceMetrics) RecordKeyLoad(string, float64) {}
func (noopKeyServiceMetrics) SetKeysLoaded(float64)         {}

// NoopKeyServiceMetrics returns a no-op metrics implementation for tests.
func NoopKeyServiceMetrics() KeyServiceMetrics { return noopKeyServiceMetrics{} }

// KeyService manages signing keys loaded from configuration URLs.
// It supports loading keys from file://, https://, and base64:// URLs.
// HTTP responses are cached by the fetcher's built-in ristretto cache keyed by SHA-512(url).
type KeyService struct {
	provider  talosconfig.ProviderInterface
	fetcher   *fetcher.Fetcher
	httpCache *ristretto.Cache[[]byte, []byte]
	metrics   KeyServiceMetrics
}

// NewKeyService creates a new key service that loads keys from config URLs.
// Keys are loaded lazily on first use to allow initialization without configured keys.
// This allows API key verification to work without signing keys (JWT verification needs them).
func NewKeyService(_ context.Context, provider talosconfig.ProviderInterface, httpClient *retryablehttp.Client, metrics KeyServiceMetrics) (*KeyService, error) {
	cache, err := ristretto.NewCache[[]byte, []byte](&ristretto.Config[[]byte, []byte]{
		NumCounters: 1000,
		MaxCost:     10 * 1024 * 1024, // 10 MB
		BufferItems: 64,
	})
	if err != nil {
		return nil, errors.Wrap(err, "create signing key cache")
	}

	f := fetcher.NewFetcher(
		fetcher.WithClient(httpClient),
		fetcher.WithCache(cache, keyServiceCacheTTL),
		fetcher.WithMaxHTTPMaxBytes(maxJWKSBytes),
	)

	return &KeyService{
		provider:  provider,
		fetcher:   f,
		httpCache: cache,
		metrics:   metrics,
	}, nil
}

// LoadSigningKeys loads all signing keys from configured URLs.
// Returns a JSONWebKeySet containing all loaded keys.
// HTTP responses are cached by the fetcher's built-in ristretto cache keyed by SHA-512(url).
//
// Every key must be an ML-DSA-87 AKP key (RFC 9964). Derived JWTs are
// ML-DSA-87 only since the PQ Phase 1 pass, so a stale Ed25519/RSA (or
// symmetric, or ML-DSA-87/65) key in the configured JWKS is a hard
// error here rather than a silently unusable or classical signer:
// rotate credentials.derived_tokens.jwt.signing_keys.urls to a fresh
// ML-DSA-87 key (talos jwk generate ml-dsa-87) before deploying.
func (ks *KeyService) LoadSigningKeys(ctx context.Context) (result jose.JSONWebKeySet, err error) {
	ctx, span := tracing.Start(ctx, "keyservice.LoadSigningKeys")
	start := time.Now()
	defer func() {
		duration := time.Since(start).Seconds()
		if err == nil {
			keyCount := len(result.Keys)
			span.SetAttributes(
				attribute.Int("key_count", keyCount),
			)
			ks.metrics.RecordKeyLoad("success", duration)
			ks.metrics.SetKeysLoaded(float64(keyCount))
		} else {
			ks.metrics.RecordKeyLoad("error", duration)
		}
		otelx.End(span, &err)
	}()

	keyURLs := ks.provider.Strings(ctx, talosconfig.KeyCredentialsDerivedTokensJWTSigningKeysURLs)
	if len(keyURLs) == 0 {
		return jose.JSONWebKeySet{}, errors.New("no signing key URLs configured (credentials.derived_tokens.jwt.signing_keys.urls)")
	}

	var keySet jose.JSONWebKeySet
	for i, keyURL := range keyURLs {
		keyData, err := ks.fetcher.FetchContext(ctx, keyURL)
		if err != nil {
			// Reference the URL by index only: base64:// URLs embed the full private JWKS,
			// and error messages flow into logs and trace span statuses.
			return jose.JSONWebKeySet{}, errors.Wrapf(err, "fetch signing key from urls[%d]", i)
		}

		if keyData.Len() > maxJWKSBytes {
			return jose.JSONWebKeySet{}, errors.Errorf("signing key document from urls[%d] exceeds %d bytes", i, maxJWKSBytes)
		}

		var fetchedSet jose.JSONWebKeySet
		if err := json.Unmarshal(keyData.Bytes(), &fetchedSet); err != nil {
			return jose.JSONWebKeySet{}, errors.Wrapf(err, "parse signing key from urls[%d]", i)
		}
		for _, key := range fetchedSet.Keys {
			if err := validateMLDSA87Key(key); err != nil {
				return jose.JSONWebKeySet{}, errors.Wrapf(err, "signing key from urls[%d]", i)
			}
			keySet.Keys = append(keySet.Keys, key)
		}
	}

	if len(keySet.Keys) == 0 {
		return jose.JSONWebKeySet{}, errors.New("no valid signing keys loaded from configuration")
	}

	return keySet, nil
}

// validateMLDSA87Key rejects any key that is not ML-DSA-87.
func validateMLDSA87Key(key jose.JSONWebKey) error {
	if key.Algorithm != "" && key.Algorithm != cnsa.SignatureAlgorithm {
		return errors.Errorf("unsupported signing key algorithm %q (want ML-DSA-87); rotate the derived-token signing key", key.Algorithm)
	}
	if !cnsa.IsSigningKey(key.Key) {
		return errors.Errorf("unsupported signing key type %T (want ML-DSA-87 AKP); rotate the derived-token signing key", key.Key)
	}
	return nil
}

// ListActiveSigningKeys returns all active signing keys for verification.
// This is the main method used by verifiers to get public keys.
func (ks *KeyService) ListActiveSigningKeys(ctx context.Context) (jose.JSONWebKeySet, error) {
	return ks.LoadSigningKeys(ctx)
}

// GetActiveSigningKey returns the active signing key for token signing.
// This is used by the admin when creating new tokens.
//
// Selection order:
//  1. If credentials.derived_tokens.jwt.signing_key_id is set, return the key
//     whose JWK "kid" matches. If no such key exists, signing fails.
//  2. Otherwise, return the first key marked with use="sig".
//  3. Fallback to the first key in the set.
func (ks *KeyService) GetActiveSigningKey(ctx context.Context) (_ jose.JSONWebKey, err error) {
	ctx, span := tracing.Start(ctx, "keyservice.GetActiveSigningKey")
	defer otelx.End(span, &err)

	keySet, err := ks.LoadSigningKeys(ctx)
	if err != nil {
		return jose.JSONWebKey{}, err
	}

	if kidHint := ks.provider.String(ctx, talosconfig.KeyCredentialsDerivedTokensJWTSigningKeyID); kidHint != "" {
		span.SetAttributes(attribute.String("signing_key_id_hint", kidHint))
		keys := keySet.Key(kidHint)
		if len(keys) == 0 {
			return jose.JSONWebKey{}, errdef.InternalError("signing key with id not found in configured JWKS").
				WithDetail("signing_key_id", kidHint)
		}
		span.SetAttributes(attribute.String("selected_kid", kidHint))
		return keys[0], nil
	}

	for _, key := range keySet.Keys {
		if key.Use == "sig" {
			if key.KeyID != "" {
				span.SetAttributes(attribute.String("selected_kid", key.KeyID))
			}
			return key, nil
		}
	}

	key := keySet.Keys[0]
	if key.KeyID != "" {
		span.SetAttributes(attribute.String("selected_kid", key.KeyID))
	}
	return key, nil
}
