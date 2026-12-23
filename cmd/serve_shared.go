package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/errgroup"

	commercialregistry "github.com/ory/talos/commercial/registry"

	"github.com/ory/x/httpx"

	"github.com/ory/talos/internal/boot"
	"github.com/ory/talos/internal/cnsa"
	talosconfig "github.com/ory/talos/internal/config"
	"github.com/ory/talos/internal/events"
	"github.com/ory/talos/internal/health"
	"github.com/ory/talos/internal/logger"
	"github.com/ory/talos/internal/persistence"
	"github.com/ory/talos/internal/registry"
	httpserver "github.com/ory/talos/internal/server/http"
	"github.com/ory/talos/internal/tracing"
	"github.com/ory/talos/internal/version"
)

// formatAddr formats host and port into an address string suitable for http.Server.Addr
func formatAddr(host string, port int) string {
	return fmt.Sprintf("%s:%d", host, port)
}

// initializeServerDependencies sets up infrastructure dependencies.
// CRITICAL: Does NOT cache config values - only infrastructure instances.
// Context is passed as first parameter, never stored in struct.
func initializeServerDependencies(ctx context.Context, provider talosconfig.ProviderInterface, mode boot.ServerMode) (*boot.ServerDependencies, func(), error) {
	// Read log config dynamically (not cached in struct)
	logLevel := provider.String(ctx, talosconfig.KeyLogLevel)
	logFormat := provider.String(ctx, talosconfig.KeyLogFormat)
	log := logger.NewLogger(logLevel, logFormat)

	log.Info(
		"Starting Ory Talos",
		slog.String("version", version.Version),
		slog.String("commit", version.Commit),
		slog.String("build_time", version.BuildTime),
		slog.String("log_level", logLevel),
		slog.String("log_format", logFormat),
	)

	// Warn once at startup if any JWT signing-key source is fetched over
	// plaintext HTTP, before any other subsystem starts.
	warnInsecureSigningKeyURLs(log, provider.Strings(ctx, talosconfig.KeyCredentialsDerivedTokensJWTSigningKeysURLs))

	// Track cleanup functions
	var cleanups []func()
	cleanup := func() {
		for _, cleanup := range slices.Backward(cleanups) {
			cleanup()
		}
	}

	// Validate the mTLS configuration before any other subsystem starts so a
	// partial serve.http.tls configuration fails startup closed instead of
	// silently serving plaintext. The loaded config is rebuilt when the HTTP
	// server is created; loading twice is trivial next to process startup.
	tlsSettings, tlsConfig, err := loadServerTLSConfig(ctx, provider)
	if err != nil {
		return nil, cleanup, err
	}
	if tlsConfig == nil {
		log.Warn("serve.http.tls is not configured: the HTTP listener is PLAINTEXT and peer authentication is DISABLED. Any admin endpoints served by this process are unauthenticated and rely entirely on the network boundary. Configure serve.http.tls.cert_file, serve.http.tls.key_file, serve.http.tls.client_ca_file, and the peer allowlists for mTLS peer authentication.")
	} else {
		log.Info(
			"mTLS peer authentication enabled on the HTTP listener",
			slog.Any("allowed_peers", tlsSettings.allowedPeers),
			slog.Any("verify_only_peers", tlsSettings.verifyOnlyPeers),
		)
	}

	// Set up tracing - we use a global trace provider instead of injecting it.
	tp, err := tracing.InitTracer(ctx, provider)
	if err != nil {
		return nil, cleanup, errors.Wrap(err, "initialize tracing")
	}
	if tp != nil {
		cleanups = append(cleanups, func() {
			log.Info("Stopping tracer")
			// Use context.WithoutCancel to inherit values but allow independent timeout
			shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)

			defer cancel()
			_ = tp.Shutdown(shutdownCtx)
		})

		log.Info(
			"Tracing initialized",
			slog.String("exporter", provider.String(ctx, talosconfig.KeyTracingExporter)),
			slog.String("endpoint", provider.String(ctx, talosconfig.KeyTracingEndpoint)),
		)
	}

	// Wire the analytics-wrapped tracer (commercial only; no-op in OSS).
	commercialregistry.ConfigureAnalyticsTracer(ctx)

	// Get database driver factories (lightweight, no initialization)
	driverFactories := commercialregistry.DatabaseDriverFactories()

	// Initialize database using factories
	dbDriver, err := initDatabaseFromProvider(ctx, provider, log, driverFactories)
	if err != nil {
		return nil, cleanup, errors.Wrap(err, "initialize database")
	}
	cleanups = append(cleanups, func() {
		if err := dbDriver.Close(); err != nil {
			log.Error("Database close error", slog.String("error", err.Error()))
		} else {
			log.Info("Database connection closed")
		}
	})

	// All drivers seed the single-tenant uuid.Nil network row required for
	// FK constraints. Commercial deployments with multitenancy enabled
	// additionally create per-tenant network rows on demand via
	// InitializeNetwork during tenant onboarding.
	if err := dbDriver.Initialize(ctx); err != nil {
		return nil, cleanup, errors.Wrap(err, "initialize database")
	}

	// Create AIP-193 compliant error writer
	writer := httpserver.NewAIPWriter(log, "www.ory.com/talos")

	// Initialize full options with database (called once)
	propOpts, err := commercialregistry.Options(ctx, provider, log.Logger, writer)
	if err != nil {
		return nil, cleanup, errors.Wrap(err, "initialize proprietary features")
	}

	commercialregistry.ConfigureCloudContextualizer(ctx, propOpts, provider)

	// Register database metrics collectors
	if propOpts.RegisterDatabaseMetrics != nil {
		propOpts.RegisterDatabaseMetrics(dbDriver, prometheus.DefaultRegisterer, log)
	}

	// Validate required config (but don't cache the values!).
	// The HMAC secret is the single source of truth for both API key
	// checksums and the derived pagination cursor encryption key.
	hmacSecret := provider.String(ctx, talosconfig.KeySecretsHMACCurrent)
	if hmacSecret == "" {
		return nil, cleanup, errors.Newf("%q is required but not set in configuration", talosconfig.KeySecretsHMACCurrent)
	}

	log.Info("Configuration validated")

	// Create health checker and add database check
	healthChecker := health.NewChecker(writer)
	healthChecker.AddDatabaseCheck(dbDriver.DB())

	// Create emitter
	emitter := events.NewOTELEmitter()

	// Create SSRF-protected HTTP client for outbound requests (JWKS fetching, etc.).
	// Must be created after tracing initialization so OTEL transport is active.
	httpClient := httpx.NewResilientClient(
		httpx.ResilientClientDisallowInternalIPs(),
	)

	// Create service factory (stores provider, not config values!)
	backendFactories := propOpts.CacheFactories
	factory, err := registry.NewServiceFactory(ctx, dbDriver, provider, emitter, httpClient, backendFactories, propOpts.RateLimiterFactory, prometheus.DefaultRegisterer)
	if err != nil {
		return nil, cleanup, errors.Wrap(err, "create service factory")
	}
	cleanups = append(cleanups, func() {
		if err := factory.Close(); err != nil {
			log.Error("Factory close error", slog.String("error", err.Error()))
		}
	})

	return &boot.ServerDependencies{
		Log:           log,
		Writer:        writer,
		Factory:       factory,
		Provider:      provider,
		HealthChecker: healthChecker,
		PropOpts:      propOpts,
		Mode:          mode,
	}, cleanup, nil
}

// warnInsecureSigningKeyURLs emits a single startup warning when any configured
// JWT signing-key source uses a plaintext http:// scheme. Such sources are
// vulnerable to man-in-the-middle tampering of the JWKS used to sign derived
// tokens, so HTTPS, file, or base64 sources are strongly preferred. Only the URL
// scheme is inspected; URL values, credentials, query strings, and key material
// are never logged.
func warnInsecureSigningKeyURLs(log *logger.Logger, urls []string) {
	var insecure []int
	for i, u := range urls {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "http://") {
			insecure = append(insecure, i)
		}
	}
	if len(insecure) == 0 {
		return
	}

	log.Warn(
		"Insecure JWT signing-key source: one or more configured URLs use a plaintext http:// scheme, which is vulnerable to man-in-the-middle tampering of the JWKS used to sign derived tokens. Use an https://, file://, or base64:// source instead.",
		slog.String("config_key", talosconfig.KeyCredentialsDerivedTokensJWTSigningKeysURLs.String()),
		slog.Int("insecure_count", len(insecure)),
		slog.Any("insecure_indexes", insecure),
	)
}

// initDatabaseFromProvider initializes database using driver factories
func initDatabaseFromProvider(ctx context.Context, provider talosconfig.ProviderInterface, log *logger.Logger, driverFactories map[string]persistence.Factory) (persistence.Persister, error) {
	// Read DSN dynamically from provider (not cached)
	dsn := provider.String(ctx, talosconfig.KeyDBDSN)
	if dsn == "" {
		return nil, errors.Errorf("database DSN is required but config key %q is not set", talosconfig.KeyDBDSN)
	}

	// Parse DSN to determine driver type (from scheme: sqlite://, postgres://, cockroach://)
	driverType, connOpts, err := persistence.ParseDSN(dsn)
	if err != nil {
		return nil, errors.Wrap(err, "parse database DSN")
	}

	// NewDriver creates the driver instance (individual drivers handle connection retry)
	driver, err := persistence.NewDriver(ctx, dsn, driverFactories)
	if err != nil {
		return nil, errors.Wrap(err, "initialize database")
	}

	log.Info(
		"Database connected",
		slog.String("driver", driverType),
		slog.Int("max_conns", connOpts.MaxConns),
		slog.Int("max_idle_conns", connOpts.MaxIdleConns),
		slog.Duration("max_conn_lifetime", connOpts.MaxConnLifetime),
		slog.Duration("max_conn_idle_time", connOpts.MaxIdleConnTime),
	)

	return driver, nil
}

// serverTLSSettings is the validated serve.http.tls configuration with
// normalized, deduplicated peer lists.
type serverTLSSettings struct {
	certFile        string
	keyFile         string
	clientCAFile    string
	allowedPeers    []string
	verifyOnlyPeers []string
}

// loadServerTLSConfig builds the HTTP listener's mTLS configuration from
// serve.http.tls.*.
//
//   - Nothing configured: returns (nil, nil, nil); the listener stays
//     plaintext (upstream behavior) and startup logs a loud warning.
//   - Partially configured (some but not all of cert_file, key_file,
//     client_ca_file; peer lists without the files; or files without any
//     peer): returns an error so startup fails closed. A peer allowlist is
//     mandatory — a valid client certificate alone never grants access.
//   - Fully configured: TLS 1.3 minimum, pure ML-KEM-1024 key
//     establishment only (admin mTLS is Klawu-controlled on both ends,
//     so no classical or middle hybrid group is offered), and
//     RequireAndVerifyClientCert against the client_ca_file bundle.
//     Peers must present ML-DSA-87 certificates and are then
//     authorized by SAN in PeerAuthMiddleware.
func loadServerTLSConfig(ctx context.Context, provider talosconfig.ProviderInterface) (*serverTLSSettings, *tls.Config, error) {
	settings := &serverTLSSettings{
		certFile:     strings.TrimSpace(provider.String(ctx, talosconfig.KeyServeHTTPTLSCertFile)),
		keyFile:      strings.TrimSpace(provider.String(ctx, talosconfig.KeyServeHTTPTLSKeyFile)),
		clientCAFile: strings.TrimSpace(provider.String(ctx, talosconfig.KeyServeHTTPTLSClientCAFile)),
	}

	allowed, err := normalizePeerList(provider.Strings(ctx, talosconfig.KeyServeHTTPTLSAllowedPeers), talosconfig.KeyServeHTTPTLSAllowedPeers)
	if err != nil {
		return nil, nil, err
	}
	verifyOnly, err := normalizePeerList(provider.Strings(ctx, talosconfig.KeyServeHTTPTLSVerifyOnlyPeers), talosconfig.KeyServeHTTPTLSVerifyOnlyPeers)
	if err != nil {
		return nil, nil, err
	}
	settings.allowedPeers = allowed
	settings.verifyOnlyPeers = verifyOnly

	if settings.certFile == "" && settings.keyFile == "" && settings.clientCAFile == "" &&
		len(allowed) == 0 && len(verifyOnly) == 0 {
		return nil, nil, nil
	}

	var missing []string
	if settings.certFile == "" {
		missing = append(missing, talosconfig.KeyServeHTTPTLSCertFile.String())
	}
	if settings.keyFile == "" {
		missing = append(missing, talosconfig.KeyServeHTTPTLSKeyFile.String())
	}
	if settings.clientCAFile == "" {
		missing = append(missing, talosconfig.KeyServeHTTPTLSClientCAFile.String())
	}
	if len(missing) > 0 {
		return nil, nil, errors.Errorf(
			"partial serve.http.tls configuration: %s must be set together with the rest of serve.http.tls (refusing to serve plaintext)",
			strings.Join(missing, ", "),
		)
	}
	if len(allowed) == 0 && len(verifyOnly) == 0 {
		return nil, nil, errors.Errorf(
			"serve.http.tls is configured but neither %s nor %s lists any peer: a peer allowlist is mandatory (refusing to start)",
			talosconfig.KeyServeHTTPTLSAllowedPeers, talosconfig.KeyServeHTTPTLSVerifyOnlyPeers,
		)
	}
	for _, peer := range allowed {
		if slices.Contains(verifyOnly, peer) {
			return nil, nil, errors.Errorf(
				"peer %q is listed in both %s and %s: list each peer in exactly one of them",
				peer, talosconfig.KeyServeHTTPTLSAllowedPeers, talosconfig.KeyServeHTTPTLSVerifyOnlyPeers,
			)
		}
	}

	cert, err := tls.LoadX509KeyPair(settings.certFile, settings.keyFile)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "load server certificate from %s and key from %s",
			talosconfig.KeyServeHTTPTLSCertFile, talosconfig.KeyServeHTTPTLSKeyFile)
	}
	if err := cnsa.ValidateLeafCertificate(cert); err != nil {
		return nil, nil, errors.Wrap(err, "server certificate must carry an ML-DSA-87 leaf (refusing to serve a classical or middle-tier leaf)")
	}

	caPEM, err := os.ReadFile(settings.clientCAFile)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "read client CA bundle from %s", talosconfig.KeyServeHTTPTLSClientCAFile)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, nil, errors.Errorf("no certificates parsed from client CA bundle %s (%s)",
			settings.clientCAFile, talosconfig.KeyServeHTTPTLSClientCAFile)
	}

	return settings, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: cnsa.InternalTLSGroups(),
		Certificates:     []tls.Certificate{cert},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        clientCAs,
	}, nil
}

// normalizePeerList normalizes and deduplicates a configured peer list,
// rejecting entries that normalize to empty so a malformed list fails startup
// instead of silently shrinking the allowlist.
func normalizePeerList(names []string, key talosconfig.Key) ([]string, error) {
	normalized := make([]string, 0, len(names))
	for _, name := range names {
		peer := httpserver.NormalizePeerName(name)
		if peer == "" {
			return nil, errors.Errorf("%s contains an empty peer name", key)
		}
		if !slices.Contains(normalized, peer) {
			normalized = append(normalized, peer)
		}
	}
	return normalized, nil
}

// createHTTPServerWithMiddleware creates an HTTP server with gateway and middleware.
// When serve.http.tls is configured the server carries the mTLS configuration
// and runServersWithErrGroup serves it with ListenAndServeTLS; otherwise
// TLSConfig is nil and the listener is plaintext.
func createHTTPServerWithMiddleware(ctx context.Context, addr string, deps *boot.ServerDependencies) (*http.Server, error) {
	handler, err := boot.HTTPHandlerFromDependencies(ctx, deps, nil)
	if err != nil {
		return nil, err
	}

	_, tlsConfig, err := loadServerTLSConfig(ctx, deps.Provider)
	if err != nil {
		return nil, err
	}

	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}, nil
}

// createMetricsHTTPServer creates the metrics HTTP server, which serves Prometheus
// metrics from gatherer alongside the health endpoints. This listener always
// stays plaintext, even when serve.http.tls enables mTLS on the HTTP
// listener: container healthchecks and Prometheus scrapers hold no client
// certificate, and the metrics/health surface is kept off public interfaces
// by the deployment's port bindings instead. OpenMetrics is enabled so
// scrapers that negotiate it (Accept: application/openmetrics-text) receive that
// exposition format, the only one that carries trace exemplars; all other scrapers
// keep receiving the classic text format.
func createMetricsHTTPServer(addr string, healthChecker *health.Checker, gatherer prometheus.Gatherer) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(gatherer, promhttp.HandlerOpts{EnableOpenMetrics: true}))

	healthxHandler := healthChecker.Handler()
	mux.Handle("/health/alive", healthxHandler.Alive())
	mux.Handle("/health/ready", healthxHandler.Ready(false))

	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// runServersWithErrGroup starts all servers using errgroup for lifecycle management
func runServersWithErrGroup(
	ctx context.Context,
	deps *boot.ServerDependencies,
	httpServer *http.Server,
	metricsServer *http.Server,
) error {
	g, ctx := errgroup.WithContext(ctx)

	// Start HTTP server. With serve.http.tls configured, TLSConfig carries
	// the server certificate and client CA bundle, so ListenAndServeTLS
	// needs no certificate files of its own.
	g.Go(func() error {
		if httpServer.TLSConfig != nil {
			deps.Log.Info("HTTP server started (mTLS)", slog.String("addr", httpServer.Addr))
			if err := httpServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return errors.Wrap(err, "HTTP server error")
			}
			return nil
		}
		deps.Log.Info("HTTP server started (plaintext)", slog.String("addr", httpServer.Addr))
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return errors.Wrap(err, "HTTP server error")
		}
		return nil
	})

	// Start metrics server (always plaintext; see createMetricsHTTPServer)
	g.Go(func() error {
		deps.Log.Info("Metrics server started", slog.String("addr", metricsServer.Addr))
		if err := metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return errors.Wrap(err, "Metrics server error")
		}
		return nil
	})

	// Handle shutdown signal
	g.Go(func() error {
		<-ctx.Done()
		deps.Log.Info("Shutdown signal received, starting graceful shutdown")

		shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()

		// Shutdown HTTP servers
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			deps.Log.Error("HTTP server shutdown error", slog.String("error", err.Error()))
		} else {
			deps.Log.Info("HTTP server stopped")
		}

		if err := metricsServer.Shutdown(shutdownCtx); err != nil {
			deps.Log.Error("Metrics server shutdown error", slog.String("error", err.Error()))
		} else {
			deps.Log.Info("Metrics server stopped")
		}

		return nil
	})

	return g.Wait()
}

// reviewed - @aeneasr - 2026-03-25
