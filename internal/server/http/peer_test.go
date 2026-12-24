package http_test

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/x/configx"

	talosconfig "github.com/ory/talos/internal/config"
	"github.com/ory/talos/internal/logger"
	httpserver "github.com/ory/talos/internal/server/http"
)

// peerTestProvider is a minimal ProviderInterface carrying only the
// serve.http.tls values the peer middleware reads.
type peerTestProvider struct {
	certFile        string
	allowedPeers    []string
	verifyOnlyPeers []string
}

func (p *peerTestProvider) String(_ context.Context, key talosconfig.Key) string {
	if key == talosconfig.KeyServeHTTPTLSCertFile {
		return p.certFile
	}
	return ""
}

func (p *peerTestProvider) Strings(_ context.Context, key talosconfig.Key) []string {
	switch key {
	case talosconfig.KeyServeHTTPTLSAllowedPeers:
		return p.allowedPeers
	case talosconfig.KeyServeHTTPTLSVerifyOnlyPeers:
		return p.verifyOnlyPeers
	default:
		return nil
	}
}

func (p *peerTestProvider) Bool(_ context.Context, _ talosconfig.Key) bool { return false }
func (p *peerTestProvider) Int(_ context.Context, _ talosconfig.Key) int   { return 0 }
func (p *peerTestProvider) Float64(_ context.Context, _ talosconfig.Key) float64 {
	return 0
}

func (p *peerTestProvider) Duration(_ context.Context, _ talosconfig.Key) time.Duration {
	return 0
}
func (p *peerTestProvider) Get(_ context.Context, _ talosconfig.Key) any { return nil }
func (p *peerTestProvider) Set(_ context.Context, _ talosconfig.Key, _ any) error {
	return nil
}

func (p *peerTestProvider) Unmarshal(_ context.Context, _ talosconfig.Key, _ any) error {
	return nil
}

func (p *peerTestProvider) ActiveRetiredValues(_ context.Context, _ talosconfig.Key) ([]string, error) {
	return nil, nil
}
func (p *peerTestProvider) UnderlyingProvider(_ context.Context) *configx.Provider { return nil }

func peerCert(dnsNames []string, commonName string) *x509.Certificate {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		panic(err)
	}
	return &x509.Certificate{
		DNSNames:  dnsNames,
		Subject:   pkix.Name{CommonName: commonName},
		PublicKey: key.PublicKey(),
	}
}

// peerRequest builds a request whose TLS state carries cert as the verified
// peer leaf. A nil cert produces a plaintext request.
func peerRequest(method, path string, cert *x509.Certificate) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	if cert != nil {
		req.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{cert},
			VerifiedChains:   [][]*x509.Certificate{{cert}},
		}
	}
	return req
}

func peerHandler(provider talosconfig.ProviderInterface) http.Handler {
	log := logger.NewLogger("error", "json")
	writer := httpserver.NewAIPWriter(log, "www.ory.com/talos")
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return httpserver.PeerAuthMiddleware(provider, writer, log)(next)
}

func TestPeerIdentity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cert *x509.Certificate
		want string
	}{
		{"nil cert", nil, ""},
		{"single SAN", peerCert([]string{"core-backend"}, ""), "core-backend"},
		{"localhost SAN skipped", peerCert([]string{"localhost", "core-backend"}, ""), "core-backend"},
		{"localhost subdomain skipped", peerCert([]string{"talos.localhost", "marketplace-data"}, ""), "marketplace-data"},
		{"first non-localhost SAN wins", peerCert([]string{"core-backend", "marketplace-data"}, ""), "core-backend"},
		{"case and trailing dot normalized", peerCert([]string{"Core-Backend."}, ""), "core-backend"},
		{"CN fallback without SAN", peerCert(nil, "core-backend"), "core-backend"},
		{"CN fallback with only localhost SAN", peerCert([]string{"localhost"}, "core-backend"), "core-backend"},
		{"no SAN and no CN", peerCert(nil, ""), ""},
		{"only localhost SAN and no CN", peerCert([]string{"localhost"}, ""), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, httpserver.PeerIdentity(tt.cert))
		})
	}
}

func TestPeerAuthMiddleware(t *testing.T) {
	t.Parallel()

	const (
		mintPath   = "/v2alpha1/admin/issuedApiKeys"
		verifyPath = "/v2alpha1/admin/apiKeys:verify"
		batchPath  = "/v2alpha1/admin/apiKeys:batchVerify"
	)

	allowed := peerCert([]string{"localhost", "core-backend"}, "")
	verifyOnly := peerCert([]string{"marketplace-data"}, "")
	unknown := peerCert([]string{"rogue-service"}, "")

	configured := &peerTestProvider{
		certFile:        "/etc/internal-pki/talos.crt",
		allowedPeers:    []string{"core-backend"},
		verifyOnlyPeers: []string{"marketplace-data"},
	}

	tests := []struct {
		name     string
		provider talosconfig.ProviderInterface
		request  *http.Request
		want     int
	}{
		{
			name:     "plaintext mode passes without TLS",
			provider: &peerTestProvider{},
			request:  peerRequest(http.MethodPost, mintPath, nil),
			want:     http.StatusOK,
		},
		{
			name:     "allowed peer may mint",
			provider: configured,
			request:  peerRequest(http.MethodPost, mintPath, allowed),
			want:     http.StatusOK,
		},
		{
			name:     "allowed peer may verify",
			provider: configured,
			request:  peerRequest(http.MethodPost, verifyPath, allowed),
			want:     http.StatusOK,
		},
		{
			name:     "verify-only peer may verify",
			provider: configured,
			request:  peerRequest(http.MethodPost, verifyPath, verifyOnly),
			want:     http.StatusOK,
		},
		{
			name:     "verify-only peer may batch verify",
			provider: configured,
			request:  peerRequest(http.MethodPost, batchPath, verifyOnly),
			want:     http.StatusOK,
		},
		{
			name:     "verify-only peer may not mint",
			provider: configured,
			request:  peerRequest(http.MethodPost, mintPath, verifyOnly),
			want:     http.StatusForbidden,
		},
		{
			name:     "verify-only peer may not GET verify",
			provider: configured,
			request:  peerRequest(http.MethodGet, verifyPath, verifyOnly),
			want:     http.StatusForbidden,
		},
		{
			name:     "verify-only peer may not use trailing slash variant",
			provider: configured,
			request:  peerRequest(http.MethodPost, verifyPath+"/", verifyOnly),
			want:     http.StatusForbidden,
		},
		{
			name:     "unknown peer is rejected",
			provider: configured,
			request:  peerRequest(http.MethodPost, verifyPath, unknown),
			want:     http.StatusForbidden,
		},
		{
			name:     "plaintext request to TLS-configured handler is rejected",
			provider: configured,
			request:  peerRequest(http.MethodPost, mintPath, nil),
			want:     http.StatusForbidden,
		},
		{
			name:     "peer lists without cert file still enforce (fail closed)",
			provider: &peerTestProvider{allowedPeers: []string{"core-backend"}},
			request:  peerRequest(http.MethodPost, mintPath, nil),
			want:     http.StatusForbidden,
		},
		{
			name:     "configured peer names are normalized",
			provider: &peerTestProvider{certFile: "talos.crt", allowedPeers: []string{" Core-Backend "}},
			request:  peerRequest(http.MethodPost, mintPath, allowed),
			want:     http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			peerHandler(tt.provider).ServeHTTP(rec, tt.request)
			assert.Equal(t, tt.want, rec.Code)
		})
	}

	t.Run("identity header is never trusted", func(t *testing.T) {
		t.Parallel()
		req := peerRequest(http.MethodPost, mintPath, unknown)
		req.Header.Set("X-Peer-Identity", "core-backend")
		req.Header.Set("X-Forwarded-Client-Cert", "core-backend")
		rec := httptest.NewRecorder()
		peerHandler(configured).ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	})

	t.Run("unverified peer certificate is not trusted", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, mintPath, nil)
		// Certificate presented but not verified against a trusted CA:
		// PeerCertificates is set, VerifiedChains is empty.
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{allowed}}
		rec := httptest.NewRecorder()
		peerHandler(configured).ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		require.Contains(t, rec.Body.String(), "PERMISSION_DENIED")
	})
}
