package http

import (
	"crypto/x509"
	"log/slog"
	"net/http"
	"strings"

	"github.com/ory/herodot"

	"github.com/ory/talos/internal/cnsa"
	talosconfig "github.com/ory/talos/internal/config"
	"github.com/ory/talos/internal/errdef"
	"github.com/ory/talos/internal/logger"
)

// NormalizePeerName canonicalizes a peer identity or configured peer name for
// comparison. DNS names are case-insensitive and may carry a trailing root
// dot, and comma-separated environment values may carry surrounding spaces,
// so all three are normalized away on both sides of the comparison.
func NormalizePeerName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// PeerIdentity returns the identity of a verified peer certificate: the first
// non-localhost DNS SAN, falling back to the subject CN when the certificate
// carries no usable DNS SAN. Service certificates commonly list "localhost"
// alongside the service name (so the same certificate can serve loopback
// traffic); localhost is never an identity, so it is skipped wherever it
// appears in the SAN list. The result is normalized with NormalizePeerName
// and is empty when the certificate carries neither a usable SAN nor a CN.
func PeerIdentity(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	for _, san := range cert.DNSNames {
		name := NormalizePeerName(san)
		if name == "" || name == "localhost" || strings.HasSuffix(name, ".localhost") {
			continue
		}
		return name
	}
	return NormalizePeerName(cert.Subject.CommonName)
}

// peerSet normalizes a configured peer list into a lookup set, dropping
// entries that normalize to empty.
func peerSet(names []string) map[string]struct{} {
	set := make(map[string]struct{}, len(names))
	for _, name := range names {
		if normalized := NormalizePeerName(name); normalized != "" {
			set[normalized] = struct{}{}
		}
	}
	return set
}

// tlsPeerAuthConfigured reports whether any serve.http.tls key is set. Any
// partial configuration still enables peer enforcement here (fail closed):
// startup validation rejects partial configuration before the listener opens,
// but a handler mounted without that validation must not silently serve
// unauthenticated traffic just because, say, only the peer lists were set.
func tlsPeerAuthConfigured(provider talosconfig.ProviderInterface, r *http.Request) bool {
	ctx := r.Context()
	return provider.String(ctx, talosconfig.KeyServeHTTPTLSCertFile) != "" ||
		provider.String(ctx, talosconfig.KeyServeHTTPTLSKeyFile) != "" ||
		provider.String(ctx, talosconfig.KeyServeHTTPTLSClientCAFile) != "" ||
		len(provider.Strings(ctx, talosconfig.KeyServeHTTPTLSAllowedPeers)) > 0 ||
		len(provider.Strings(ctx, talosconfig.KeyServeHTTPTLSVerifyOnlyPeers)) > 0
}

// PeerAuthMiddleware authorizes requests by mTLS peer identity.
//
// When no serve.http.tls configuration is set, the listener is plaintext
// (upstream behavior) and requests pass through unchecked; startup logs a
// loud warning in that mode. When TLS is configured, the identity is taken
// only from the verified client certificate chain (r.TLS.VerifiedChains) —
// never from a header — and:
//
//   - allowed_peers may call every route;
//   - verify_only_peers may only POST the verify and batch-verify routes;
//   - every other peer, a missing or unverified certificate, and a plaintext
//     request reaching a TLS-configured handler are rejected with 403.
//
// The peer lists are read from the provider per request like the CORS
// settings, but the keys are immutable, so a changed list requires a restart
// and can never diverge from the listener's TLS configuration at runtime.
func PeerAuthMiddleware(provider talosconfig.ProviderInterface, writer herodot.Writer, log *logger.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !tlsPeerAuthConfigured(provider, r) {
				next.ServeHTTP(w, r)
				return
			}

			ctx := r.Context()
			identity := verifiedPeerIdentity(r)
			allowed := peerSet(provider.Strings(ctx, talosconfig.KeyServeHTTPTLSAllowedPeers))
			verifyOnly := peerSet(provider.Strings(ctx, talosconfig.KeyServeHTTPTLSVerifyOnlyPeers))

			if identity != "" {
				if _, ok := allowed[identity]; ok {
					next.ServeHTTP(w, r)
					return
				}
				if _, ok := verifyOnly[identity]; ok && isVerifyOnlyRoute(r) {
					next.ServeHTTP(w, r)
					return
				}
			}

			if log != nil {
				log.WarnContext(
					ctx, "mTLS peer rejected",
					slog.String("peer", identity),
					slog.String("method", r.Method),
					slog.String("path", r.URL.Path),
				)
			}
			writer.WriteError(w, r, errdef.ErrForbidden().
				WithReason("the peer identity is not authorized for this endpoint"))
		})
	}
}

// verifiedPeerIdentity extracts the peer identity from the verified client
// certificate chain. PeerCertificates alone are not trusted: without a
// verified chain (plaintext request, or a listener that did not verify the
// client certificate) there is no identity. The leaf must carry an
// ML-DSA-87 public key: admin mTLS is Klawu-controlled on both ends, so
// a classical or middle-parameter peer certificate fails closed even if
// its SAN is allowlisted.
func verifiedPeerIdentity(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if !cnsa.IsSigningKey(leaf.PublicKey) {
		return ""
	}
	return PeerIdentity(leaf)
}

// isVerifyOnlyRoute reports whether the request is one of the two routes a
// verify-only peer may call. The match is exact (method and path): no prefix
// or suffix variant inherits access.
func isVerifyOnlyRoute(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	switch r.URL.Path {
	case "/v2alpha1/admin/apiKeys:verify", "/v2alpha1/admin/apiKeys:batchVerify":
		return true
	default:
		return false
	}
}
