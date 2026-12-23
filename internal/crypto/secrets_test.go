package crypto_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/talos/internal/crypto"
	"github.com/ory/talos/internal/testutil"

	"github.com/ory/x/configx"
)

func TestHMACSecretsForVerification(t *testing.T) {
	t.Parallel()

	t.Run("HMAC-specific secret configured with retired", func(t *testing.T) {
		t.Parallel()

		provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
			"secrets": map[string]any{
				"hmac": map[string]any{
					"current": "hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
					"retired": []map[string]any{
						{"value": "old-hmac-secret-32chars-1234567890123456-padding-to-the-64-character-minimum-0123456789"},
					},
				},
			},
		}))
		ctx := context.Background()

		secrets, err := crypto.HMACSecretsForVerification(ctx, provider)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
			"old-hmac-secret-32chars-1234567890123456-padding-to-the-64-character-minimum-0123456789",
		}, secrets)
	})

	t.Run("legacy bare-string retired secret is accepted", func(t *testing.T) {
		t.Parallel()

		// Config written before retired values gained expiry stored retired HMAC
		// secrets as bare strings, not the {"value": ...} object shape. Those
		// bytes are still on disk and must decode to a never-expiring secret that
		// is offered for verification. This is the crypto-layer backward-compat
		// contract for the JSON DB change in issue 12213.
		provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
			"secrets": map[string]any{
				"hmac": map[string]any{
					"current": "hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
					"retired": []any{"old-hmac-secret-32chars-1234567890123456-padding-to-the-64-character-minimum-0123456789"},
				},
			},
		}))
		ctx := context.Background()

		secrets, err := crypto.HMACSecretsForVerification(ctx, provider)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
			"old-hmac-secret-32chars-1234567890123456-padding-to-the-64-character-minimum-0123456789",
		}, secrets)
	})

	t.Run("HMAC configured with empty retired", func(t *testing.T) {
		t.Parallel()

		provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
			"secrets": map[string]any{
				"hmac": map[string]any{
					"current": "hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
					"retired": []map[string]any{},
				},
			},
		}))
		ctx := context.Background()

		secrets, err := crypto.HMACSecretsForVerification(ctx, provider)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
		}, secrets)
	})

	t.Run("retired secret with future expiry is retained", func(t *testing.T) {
		t.Parallel()

		provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
			"secrets": map[string]any{
				"hmac": map[string]any{
					"current": "hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
					"retired": []map[string]any{
						{
							"value":      "old-hmac-secret-32chars-1234567890123456-padding-to-the-64-character-minimum-0123456789",
							"expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
						},
					},
				},
			},
		}))
		ctx := context.Background()

		secrets, err := crypto.HMACSecretsForVerification(ctx, provider)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
			"old-hmac-secret-32chars-1234567890123456-padding-to-the-64-character-minimum-0123456789",
		}, secrets)
	})

	t.Run("retired secret with past expiry is dropped", func(t *testing.T) {
		t.Parallel()

		provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
			"secrets": map[string]any{
				"hmac": map[string]any{
					"current": "hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
					"retired": []map[string]any{
						{
							"value":      "expired-hmac-secret-32chars-123456789012-padding-to-the-64-character-minimum-0123456789",
							"expires_at": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
						},
						{"value": "kept-hmac-secret-32chars-12345678901234567-padding-to-the-64-character-minimum-0123456789"},
					},
				},
			},
		}))
		ctx := context.Background()

		secrets, err := crypto.HMACSecretsForVerification(ctx, provider)
		require.NoError(t, err)
		assert.Equal(t, []string{
			"hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
			"kept-hmac-secret-32chars-12345678901234567-padding-to-the-64-character-minimum-0123456789",
		}, secrets)
	})

	// Note: the "HMAC not configured" path is unreachable in production because
	// the config schema requires secrets.hmac.current. Schema-level enforcement
	// is covered by TestNewProvider_RequiresSecretsAtSchemaLevel in
	// internal/config. The defensive runtime guard here remains as belt-and-
	// suspenders.
}

func TestHMACSecretForSigning(t *testing.T) {
	t.Parallel()

	t.Run("HMAC-specific secret configured", func(t *testing.T) {
		t.Parallel()

		provider := testutil.NewTestProvider(t, configx.WithValues(map[string]any{
			"secrets": map[string]any{
				"hmac": map[string]any{
					"current": "hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789",
				},
			},
		}))
		ctx := context.Background()

		secret, err := crypto.HMACSecretForSigning(ctx, provider)
		require.NoError(t, err)
		assert.Equal(t, "hmac-secret-32chars-minimum-12345678901234-padding-to-the-64-character-minimum-0123456789", secret)
	})

	// Note: the "HMAC not configured" path is unreachable in production because
	// the config schema requires secrets.hmac.current.
}

// reviewed - @aeneasr - 2026-03-26
