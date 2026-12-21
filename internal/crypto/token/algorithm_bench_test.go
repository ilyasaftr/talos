package token

import (
	"crypto/mldsa"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/ory/talos/internal/crypto"
)

// Benchmark JWT vs Macaroon token operations

// benchMacaroonSecret is a fixed HMAC secret used for macaroon benchmarks.
var benchMacaroonSecret = []byte("bench-hmac-secret-must-be-at-least-32-bytes!")

func setupBenchClaims(_ *testing.B) *Claims {
	now := time.Now()
	return &Claims{
		tokenID:   crypto.GenerateKeyID(),
		subject:   "user-bench",
		issuer:    "https://bench.example.com",
		tokenType: TokenTypeDerived,
		keyID:     "key-bench",
		parentID:  "parent-bench",
		actorID:   "user-123",
		scopes:    []string{"read", "write", "admin"},
		metadata: map[string]any{
			"app": "benchmark",
			"env": "test",
		},
		issuedAt:  now,
		expiresAt: now.Add(1 * time.Hour),
		notBefore: now,
	}
}

// JWT Signing Benchmarks

func BenchmarkJWT_Sign_MLDSA44(b *testing.B) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(b, err)

	signer, err := NewJWTSigner(privateKey, "test-key")
	require.NoError(b, err)

	claims := setupBenchClaims(b)
	ctx := b.Context()

	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		_, err := signer.Sign(ctx, claims)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkJWT_Verify_MLDSA44(b *testing.B) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(b, err)

	signer, err := NewJWTSigner(privateKey, "test-key")
	require.NoError(b, err)

	keySet := keySetForSigners(b, signer)

	claims := setupBenchClaims(b)
	ctx := b.Context()

	// Create token
	token, err := signer.Sign(ctx, claims)
	require.NoError(b, err)

	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		_, err := verifyJWTWithKeySet(ctx, token, keySet, 0)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// Macaroon Signing Benchmarks

func BenchmarkMacaroon_Sign(b *testing.B) {
	signer, err := NewMacaroonSigner(benchMacaroonSecret, "https://bench.example.com", "mc")
	require.NoError(b, err)

	claims := setupBenchClaims(b)
	ctx := b.Context()

	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		_, err := signer.Sign(ctx, claims)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMacaroon_Verify(b *testing.B) {
	signer, err := NewMacaroonSigner(benchMacaroonSecret, "https://bench.example.com", "mc")
	require.NoError(b, err)

	secrets := [][]byte{benchMacaroonSecret}

	claims := setupBenchClaims(b)
	ctx := b.Context()

	token, err := signer.Sign(ctx, claims)
	require.NoError(b, err)

	b.ResetTimer()
	b.ReportAllocs()
	for b.Loop() {
		_, err := VerifyMacaroonWithSecrets(ctx, token, secrets, []string{"https://bench.example.com"}, []string{"mc"}, testClockSkew)
		if err != nil {
			b.Fatal(err)
		}
	}
}

// Parallel benchmarks for realistic workloads

func BenchmarkJWT_Sign_MLDSA44_Parallel(b *testing.B) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(b, err)

	signer, err := NewJWTSigner(privateKey, "test-key")
	require.NoError(b, err)

	claims := setupBenchClaims(b)
	ctx := b.Context()

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := signer.Sign(ctx, claims)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkJWT_Verify_MLDSA44_Parallel(b *testing.B) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(b, err)

	signer, err := NewJWTSigner(privateKey, "test-key")
	require.NoError(b, err)

	keySet := keySetForSigners(b, signer)

	claims := setupBenchClaims(b)
	ctx := b.Context()

	// Create token
	token, err := signer.Sign(ctx, claims)
	require.NoError(b, err)

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := verifyJWTWithKeySet(ctx, token, keySet, 0)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkMacaroon_Sign_Parallel(b *testing.B) {
	signer, err := NewMacaroonSigner(benchMacaroonSecret, "https://bench.example.com", "mc")
	require.NoError(b, err)

	claims := setupBenchClaims(b)
	ctx := b.Context()

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := signer.Sign(ctx, claims)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkMacaroon_Verify_Parallel(b *testing.B) {
	signer, err := NewMacaroonSigner(benchMacaroonSecret, "https://bench.example.com", "mc")
	require.NoError(b, err)

	secrets := [][]byte{benchMacaroonSecret}

	claims := setupBenchClaims(b)
	ctx := b.Context()

	token, err := signer.Sign(ctx, claims)
	require.NoError(b, err)

	b.ResetTimer()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, err := VerifyMacaroonWithSecrets(ctx, token, secrets, []string{"https://bench.example.com"}, []string{"mc"}, testClockSkew)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}

// Token size benchmarks

func BenchmarkTokenSize_JWT(b *testing.B) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(b, err)

	signer, err := NewJWTSigner(privateKey, "test-key")
	require.NoError(b, err)

	claims := setupBenchClaims(b)
	ctx := b.Context()

	token, err := signer.Sign(ctx, claims)
	require.NoError(b, err)

	b.ReportMetric(float64(len(token)), "bytes/token")
}

func BenchmarkTokenSize_Macaroon(b *testing.B) {
	signer, err := NewMacaroonSigner(benchMacaroonSecret, "https://bench.example.com", "mc")
	require.NoError(b, err)

	claims := setupBenchClaims(b)
	ctx := b.Context()

	token, err := signer.Sign(ctx, claims)
	require.NoError(b, err)

	b.ReportMetric(float64(len(token)), "bytes/token")
}
