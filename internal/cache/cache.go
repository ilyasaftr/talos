// Package cache provides caching interfaces and implementations for API key verification.
package cache

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"time"

	"github.com/cockroachdb/errors"

	"github.com/ory/talos/internal/cnsa"
)

// Metrics provides cache performance statistics.
// Satisfied by ristretto.Metrics and custom cache implementations.
type Metrics interface {
	Hits() uint64
	Misses() uint64
	Ratio() float64
	KeysAdded() uint64
	KeysEvicted() uint64
	KeysUpdated() uint64
	CostAdded() uint64
	CostEvicted() uint64
	String() string
}

// Cache is a type-safe cache interface for storing values of type T.
// Implementations handle serialization internally.
// Network ID is extracted from context for multi-tenant key isolation.
type Cache[T any] interface {
	// Get returns (value, true, nil) on hit, (zero, false, nil) on miss,
	// or (zero, false, error) on failure.
	Get(ctx context.Context, key string) (T, bool, error)

	// Set stores a value under key. If ttl is 0, the cache's default TTL is
	// used.
	//
	// key is the value's stable identifier — the API key's key_id. Keying by
	// key_id (rather than the raw secret) lets callers that hold only the
	// key_id — admin mutations and the self-revoke path never have the raw
	// secret — invalidate the entry via Delete.
	Set(ctx context.Context, key string, value T, ttl time.Duration) error

	// Delete removes the value previously stored under key. Delete on an
	// unknown key is a no-op (returns nil).
	//
	// Invalidation is immediate with a shared backing store (redis) and on the
	// local replica for an in-memory store. Cross-replica in-memory eviction is
	// not possible without pub/sub; such entries expire at their TTL.
	Delete(ctx context.Context, key string) error

	Close() error
	Metrics() Metrics

	// Wait blocks until pending async writes are visible to subsequent Get
	// calls. Test-only; a no-op for synchronous backends.
	Wait()
}

// Config contains common cache configuration.
type Config struct {
	Type string        // "memory" or "redis"
	TTL  time.Duration // Default TTL for cache entries

	// Memory cache
	MemoryMaxSize     int64
	MemoryNumCounters int64

	// Redis cache
	RedisAddrs           []string
	RedisPassword        string
	RedisDB              int
	RedisPoolSize        int
	RedisMinIdleConns    int
	RedisConnMaxIdleTime time.Duration
	RedisConnMaxLifetime time.Duration
	RedisTimeout         time.Duration
	RedisTLSEnabled      bool
	RedisTLSCertFile     string
	RedisTLSKeyFile      string
	RedisTLSCAFile       string
}

// RedisTLSConfig builds a *tls.Config initialized from the configured CA (system pool by default)
// with TLS 1.3 as the minimum version and pure ML-KEM-1024 key
// establishment only (Redis --tls-groups MLKEM1024 handshake-proven
// on redis:8.12.2-alpine). Callers must check cfg.RedisTLSEnabled
// before calling — this helper always builds a config and only errors when the
// system cert pool cannot be loaded. Shared between cache and rate-limiter
// Redis constructors so TLS behavior stays consistent.
func (cfg *Config) RedisTLSConfig() (*tls.Config, error) {
	var certPool *x509.CertPool
	if cfg.RedisTLSCAFile != "" {
		pem, err := os.ReadFile(cfg.RedisTLSCAFile)
		if err != nil {
			return nil, errors.Wrap(err, "read Redis TLS CA file")
		}
		certPool = x509.NewCertPool()
		if !certPool.AppendCertsFromPEM(pem) {
			return nil, errors.New("Redis TLS CA file contains no certificates")
		}
	} else {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, errors.Wrap(err, "load system TLS cert pool")
		}
		certPool = pool
	}
	tlsCfg := &tls.Config{
		RootCAs:          certPool,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: cnsa.InternalTLSGroups(),
	}
	if (cfg.RedisTLSCertFile == "") != (cfg.RedisTLSKeyFile == "") {
		return nil, errors.New("Redis TLS client cert and key must be set together")
	}
	if cfg.RedisTLSCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.RedisTLSCertFile, cfg.RedisTLSKeyFile)
		if err != nil {
			return nil, errors.Wrap(err, "load Redis TLS client certificate")
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return tlsCfg, nil
}

// reviewed - @aeneasr - 2026-03-25
