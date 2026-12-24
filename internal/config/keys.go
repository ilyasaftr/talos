package config

// Key is a type-safe configuration key with compile-time safety.
// The unexported field prevents construction of arbitrary keys outside this package.
type Key struct {
	s string
}

func (k Key) String() string {
	return k.s
}

//nolint:gochecknoglobals // Intentional global constants for type-safe config keys
var (
	// KeyServeHTTPRequestLogExcludeHealthEndpoints excludes health endpoints from request logging.
	KeyServeHTTPRequestLogExcludeHealthEndpoints = Key{s: "serve.http.request_log.exclude_health_endpoints"}
	// KeyServeHTTPHost is the HTTP server listen host.
	KeyServeHTTPHost = Key{s: "serve.http.host"}
	// KeyServeHTTPPort is the HTTP server listen port.
	KeyServeHTTPPort = Key{s: "serve.http.port"}

	// KeyServeHTTPTLSCertFile is the PEM file with the HTTP server certificate
	// (leaf plus any intermediates). Setting it together with the key and
	// client CA files enables mTLS on the HTTP listener. Immutable.
	KeyServeHTTPTLSCertFile = Key{s: "serve.http.tls.cert_file"}
	// KeyServeHTTPTLSKeyFile is the PEM file with the HTTP server private key.
	// Immutable.
	KeyServeHTTPTLSKeyFile = Key{s: "serve.http.tls.key_file"}
	// KeyServeHTTPTLSClientCAFile is the PEM bundle of client CAs trusted to
	// issue peer certificates. It may contain more than one CA (for example a
	// classical and a post-quantum CA) so peers issued by either can connect.
	// Immutable.
	KeyServeHTTPTLSClientCAFile = Key{s: "serve.http.tls.client_ca_file"}
	// KeyServeHTTPTLSAllowedPeers lists peer identities (first non-localhost
	// DNS SAN of the verified client certificate, CN fallback) with full
	// access to the HTTP listener. Immutable.
	KeyServeHTTPTLSAllowedPeers = Key{s: "serve.http.tls.allowed_peers"}
	// KeyServeHTTPTLSVerifyOnlyPeers lists peer identities that may only call
	// the verify and batch-verify endpoints. Immutable.
	KeyServeHTTPTLSVerifyOnlyPeers = Key{s: "serve.http.tls.verify_only_peers"}

	// KeyServeMetricsHost is the metrics server listen host.
	KeyServeMetricsHost = Key{s: "serve.metrics.host"}
	// KeyServeMetricsPort is the metrics server listen port.
	KeyServeMetricsPort = Key{s: "serve.metrics.port"}

	// KeyServeHTTPCORSEnabled enables CORS support.
	KeyServeHTTPCORSEnabled = Key{s: "serve.http.cors.enabled"}
	// KeyServeHTTPCORSAllowedOrigins lists allowed CORS origins.
	KeyServeHTTPCORSAllowedOrigins = Key{s: "serve.http.cors.allowed_origins"}
	// KeyServeHTTPCORSAllowedMethods lists allowed CORS methods.
	KeyServeHTTPCORSAllowedMethods = Key{s: "serve.http.cors.allowed_methods"}
	// KeyServeHTTPCORSAllowedHeaders lists allowed CORS headers.
	KeyServeHTTPCORSAllowedHeaders = Key{s: "serve.http.cors.allowed_headers"}
	// KeyServeHTTPCORSExposedHeaders lists exposed CORS response headers.
	KeyServeHTTPCORSExposedHeaders = Key{s: "serve.http.cors.exposed_headers"}
	// KeyServeHTTPCORSAllowCreds enables CORS credentials.
	KeyServeHTTPCORSAllowCreds = Key{s: "serve.http.cors.allow_credentials"}
	// KeyServeHTTPCORSMaxAge is the CORS preflight cache duration in seconds.
	KeyServeHTTPCORSMaxAge = Key{s: "serve.http.cors.max_age"}
	// KeyServeHTTPCORSDebug enables CORS debug logging.
	KeyServeHTTPCORSDebug = Key{s: "serve.http.cors.debug"}

	// KeyDBDSN is the database connection string. Scheme determines driver.
	KeyDBDSN = Key{s: "db.dsn"}

	// KeyLogLevel is the log verbosity level.
	KeyLogLevel = Key{s: "log.level"}
	// KeyLogFormat is the log output format.
	KeyLogFormat = Key{s: "log.format"}

	// KeyCredentialsAPIKeysDefaultTTL is the default API key time-to-live.
	// Schema default is 2160h (90 days). Never-expire is never a default:
	// it requires an explicit ttl of 0s plus never_expire_acknowledged.
	KeyCredentialsAPIKeysDefaultTTL = Key{s: "credentials.api_keys.default_ttl"}
	// KeyCredentialsAPIKeysMaxTTL caps finite API key TTLs.
	KeyCredentialsAPIKeysMaxTTL = Key{s: "credentials.api_keys.max_ttl"}
	// KeyCredentialsAPIKeysAllowNeverExpire is the admin ceiling for
	// never-expire keys. When false, explicit never-expire is rejected.
	KeyCredentialsAPIKeysAllowNeverExpire = Key{s: "credentials.api_keys.allow_never_expire"}
	// KeyCredentialsAPIKeysPrefixCurrent is the generic issued-token prefix.
	KeyCredentialsAPIKeysPrefixCurrent = Key{s: "credentials.api_keys.prefix.current"}
	// KeyCredentialsAPIKeysPrefixUser is the user-token prefix (klawu_uat).
	KeyCredentialsAPIKeysPrefixUser = Key{s: "credentials.api_keys.prefix.user"}
	// KeyCredentialsAPIKeysPrefixAccount is the account-token prefix (klawu_oat).
	KeyCredentialsAPIKeysPrefixAccount = Key{s: "credentials.api_keys.prefix.account"}

	// KeyCredentialsDerivedTokensDefaultTTL is the default derived JWT time-to-live.
	KeyCredentialsDerivedTokensDefaultTTL = Key{s: "credentials.derived_tokens.default_ttl"}
	// KeyCredentialsDerivedTokensJWTSigningKeysURLs lists JWT signing key URLs.
	KeyCredentialsDerivedTokensJWTSigningKeysURLs = Key{s: "credentials.derived_tokens.jwt.signing_keys.urls"}
	// KeyCredentialsDerivedTokensJWTSigningKeyID is the optional JWK "kid" used to select the active signing key.
	// If set and no key with that kid exists, signing fails. If unset, the service prefers the first key
	// with use="sig", falling back to the first key in the set.
	KeyCredentialsDerivedTokensJWTSigningKeyID = Key{s: "credentials.derived_tokens.jwt.signing_key_id"}

	// KeyCredentialsIssuer is the token issuer claim for all derived tokens.
	KeyCredentialsIssuer = Key{s: "credentials.issuer"}
	// KeyCredentialsIssuerRetired lists retired issuer URLs accepted during token verification.
	KeyCredentialsIssuerRetired = Key{s: "credentials.issuer_retired"}
	// KeyCredentialsClockSkew is the maximum allowed clock skew for timestamp and token validation.
	KeyCredentialsClockSkew = Key{s: "credentials.clock_skew"}

	// KeyTracingEnabled enables OpenTelemetry tracing.
	KeyTracingEnabled = Key{s: "tracing.enabled"}
	// KeyTracingServiceName is the OTEL service name.
	KeyTracingServiceName = Key{s: "tracing.service_name"}
	// KeyTracingServiceVersion is the OTEL service version.
	KeyTracingServiceVersion = Key{s: "tracing.service_version"}
	// KeyTracingEnvironment is the OTEL deployment environment.
	KeyTracingEnvironment = Key{s: "tracing.environment"}
	// KeyTracingExporter is the OTEL exporter type.
	KeyTracingExporter = Key{s: "tracing.exporter"}
	// KeyTracingEndpoint is the OTEL collector endpoint.
	KeyTracingEndpoint = Key{s: "tracing.endpoint"}
	// KeyTracingSampleRate is the trace sampling rate.
	KeyTracingSampleRate = Key{s: "tracing.sample_rate"}

	// KeySecretsHMACCurrent is the current HMAC secret for new key generation.
	// It also seeds the pagination cursor encryption key via
	// crypto.DerivePaginationKey.
	KeySecretsHMACCurrent = Key{s: "secrets.hmac.current"}
	// KeySecretsHMACRetired lists retired HMAC secrets for verification during rotation.
	KeySecretsHMACRetired = Key{s: "secrets.hmac.retired"}

	// KeyCacheType is the cache backend type (noop, memory, redis).
	KeyCacheType = Key{s: "cache.type"}
	// KeyCacheEnabled enables API key verification caching. Hot-reloadable and tenant-configurable.
	KeyCacheEnabled = Key{s: "cache.enabled"}
	// KeyCacheTTL is the default cache entry time-to-live.
	KeyCacheTTL = Key{s: "cache.ttl"}
	// KeyCacheMemoryMaxSize is the in-memory cache size limit in bytes.
	KeyCacheMemoryMaxSize = Key{s: "cache.memory.max_size"}
	// KeyCacheMemoryNumCounters is the number of frequency counters for admission.
	KeyCacheMemoryNumCounters = Key{s: "cache.memory.num_counters"}
	// KeyCacheRedisAddrs lists Redis server addresses.
	KeyCacheRedisAddrs = Key{s: "cache.redis.addrs"}
	// KeyCacheRedisPassword is the Redis authentication password.
	KeyCacheRedisPassword = Key{s: "cache.redis.password"}
	// KeyCacheRedisDB is the Redis database number.
	KeyCacheRedisDB = Key{s: "cache.redis.db"}
	// KeyCacheRedisPoolSize limits the Redis pool size.
	KeyCacheRedisPoolSize = Key{s: "cache.redis.pool_size"}
	// KeyCacheRedisTimeout configures Redis operation timeout.
	KeyCacheRedisTimeout = Key{s: "cache.redis.timeout"}
	// KeyCacheRedisMinIdleConns sets the minimum number of idle connections kept open.
	KeyCacheRedisMinIdleConns = Key{s: "cache.redis.min_idle_conns"}
	// KeyCacheRedisConnMaxIdleTime is the maximum duration a connection may be idle before being closed.
	KeyCacheRedisConnMaxIdleTime = Key{s: "cache.redis.conn_max_idle_time"}
	// KeyCacheRedisConnMaxLifetime is the maximum duration a connection may be reused.
	KeyCacheRedisConnMaxLifetime = Key{s: "cache.redis.conn_max_lifetime"}
	// KeyCacheRedisTLSEnabled enables TLS for the Redis connection.
	KeyCacheRedisTLSEnabled = Key{s: "cache.redis.tls.enabled"}
	// KeyCacheRedisTLSCertFile is the client certificate for Redis mTLS
	// (tls-auth-clients yes). Classical leaf: Redis/OpenSSL cannot verify
	// ML-DSA-87 client leaves (exception 10).
	KeyCacheRedisTLSCertFile = Key{s: "cache.redis.tls.cert_file"}
	// KeyCacheRedisTLSKeyFile is the client private key for Redis mTLS.
	KeyCacheRedisTLSKeyFile = Key{s: "cache.redis.tls.key_file"}
	// KeyCacheRedisTLSCAFile is the CA bundle verifying the Redis server.
	// Empty falls back to the system cert pool.
	KeyCacheRedisTLSCAFile = Key{s: "cache.redis.tls.ca_file"}

	// KeyMultitenancyEnabled enables multi-tenancy (commercial only).
	KeyMultitenancyEnabled = Key{s: "multitenancy.enabled"}
	// KeyMultitenancyNetworks lists tenant network configurations.
	KeyMultitenancyNetworks = Key{s: "multitenancy.networks"}

	// KeyServeHTTPClientIPSource specifies how to resolve client IPs for IP restriction checks.
	// Hot-reloadable: read dynamically per request.
	KeyServeHTTPClientIPSource = Key{s: "serve.http.client_ip_source"}

	// KeyServeHTTPTrustForwardedHost controls whether the X-Forwarded-Host header is trusted
	// for tenant routing. Only enable when Talos runs behind a reverse proxy that strips or
	// overwrites this header from untrusted clients. Immutable: requires server restart.
	KeyServeHTTPTrustForwardedHost = Key{s: "serve.http.trust_forwarded_host"}

	// KeyRateLimitEnabled enables rate limit enforcement (commercial only). Hot-reloadable.
	KeyRateLimitEnabled = Key{s: "rate_limit.enabled"}
	// KeyRateLimitBackend is the rate limit counter backend type (memory, redis). Immutable.
	KeyRateLimitBackend = Key{s: "rate_limit.backend"}

	// KeyLastUsedQueueSize is the buffer size for the async last-used update queue.
	// Immutable: requires server restart to change.
	KeyLastUsedQueueSize = Key{s: "last_used.queue_size"}
	// KeyLastUsedFlushSize is the number of updates per shard that triggers a batch flush.
	// Immutable: requires server restart to change.
	KeyLastUsedFlushSize = Key{s: "last_used.flush_size"}
	// KeyLastUsedFlushInterval is the maximum time between batch flushes.
	// Immutable: requires server restart to change.
	KeyLastUsedFlushInterval = Key{s: "last_used.flush_interval"}
	// KeyLastUsedNumWorkers is the number of goroutines processing last-used batches.
	// Immutable: requires server restart to change.
	KeyLastUsedNumWorkers = Key{s: "last_used.num_workers"}

	// KeyQuotaAPIKeysMax is the maximum number of non-revoked API keys a tenant
	// may hold (issued + imported). Set by the platform config pipeline from the
	// project's plan; absent for metered tiers. Hot-reloadable.
	KeyQuotaAPIKeysMax = Key{s: "quota.api_keys_max"}
)

// reviewed - @aeneasr - 2026-03-25
