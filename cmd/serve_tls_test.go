package cmd

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/phayes/freeport"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/x/cmdx"
	"github.com/ory/x/configx"

	"github.com/ory/talos/internal/boot"
	talosconfig "github.com/ory/talos/internal/config"
	"github.com/ory/talos/internal/testutil"
)

// testCA is a throwaway ML-DSA-87 CA for mTLS tests.
type testCA struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, commonName string) *testCA {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          testSerial(t),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{
		cert: cert,
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

// issue creates a leaf certificate with the given DNS SANs, usable as both a
// server and a client certificate (the per-service identity pattern). It
// returns the PEM cert/key and the parsed tls.Certificate.
func (ca *testCA) issue(t *testing.T, dnsNames []string) (certPEM, keyPEM []byte, pair tls.Certificate) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: testSerial(t),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.PublicKey(), ca.key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err = tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return certPEM, keyPEM, pair
}

func testSerial(t *testing.T) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require.NoError(t, err)
	return serial
}

func writeTestFile(t *testing.T, dir, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

// tlsTestFiles holds a server key pair and CA bundle on disk.
type tlsTestFiles struct {
	certFile     string
	keyFile      string
	clientCAFile string
	serverCA     *testCA
	peerCA       *testCA
}

func newTLSTestFiles(t *testing.T) *tlsTestFiles {
	t.Helper()
	dir := t.TempDir()
	serverCA := newTestCA(t, "test-server-ca")
	peerCA := newTestCA(t, "test-peer-ca")
	certPEM, keyPEM, _ := serverCA.issue(t, []string{"talos", "localhost"})
	return &tlsTestFiles{
		certFile:     writeTestFile(t, dir, "talos.crt", certPEM),
		keyFile:      writeTestFile(t, dir, "talos.key", keyPEM),
		clientCAFile: writeTestFile(t, dir, "ca-bundle.crt", append(serverCA.pem, peerCA.pem...)),
		serverCA:     serverCA,
		peerCA:       peerCA,
	}
}

func (f *tlsTestFiles) providerValues(allowed, verifyOnly []string) map[string]any {
	if allowed == nil {
		allowed = []string{}
	}
	if verifyOnly == nil {
		verifyOnly = []string{}
	}
	return map[string]any{
		talosconfig.KeyServeHTTPTLSCertFile.String():        f.certFile,
		talosconfig.KeyServeHTTPTLSKeyFile.String():         f.keyFile,
		talosconfig.KeyServeHTTPTLSClientCAFile.String():    f.clientCAFile,
		talosconfig.KeyServeHTTPTLSAllowedPeers.String():    allowed,
		talosconfig.KeyServeHTTPTLSVerifyOnlyPeers.String(): verifyOnly,
	}
}

func TestLoadServerTLSConfig(t *testing.T) {
	t.Parallel()
	files := newTLSTestFiles(t)

	load := func(t *testing.T, values map[string]any) (*serverTLSSettings, *tls.Config, error) {
		t.Helper()
		provider := testutil.NewTestProvider(t, configx.WithValues(values))
		return loadServerTLSConfig(t.Context(), provider)
	}

	t.Run("unset is plaintext", func(t *testing.T) {
		t.Parallel()
		settings, tlsConfig, err := load(t, map[string]any{})
		require.NoError(t, err)
		assert.Nil(t, settings)
		assert.Nil(t, tlsConfig)
	})

	t.Run("full configuration", func(t *testing.T) {
		t.Parallel()
		settings, tlsConfig, err := load(t, files.providerValues(
			[]string{"Core-Backend", "core-backend"}, []string{"marketplace-data"},
		))
		require.NoError(t, err)
		require.NotNil(t, tlsConfig)
		assert.Equal(t, []string{"core-backend"}, settings.allowedPeers, "peers are normalized and deduplicated")
		assert.Equal(t, []string{"marketplace-data"}, settings.verifyOnlyPeers)
		assert.Equal(t, uint16(tls.VersionTLS13), tlsConfig.MinVersion)
		assert.Equal(t, []tls.CurveID{tls.MLKEM1024}, tlsConfig.CurvePreferences)
		assert.Equal(t, tls.RequireAndVerifyClientCert, tlsConfig.ClientAuth)
		assert.NotNil(t, tlsConfig.ClientCAs)
		assert.Len(t, tlsConfig.Certificates, 1)
	})

	t.Run("verify-only peers without allowed peers is valid", func(t *testing.T) {
		t.Parallel()
		_, tlsConfig, err := load(t, files.providerValues(nil, []string{"marketplace-data"}))
		require.NoError(t, err)
		assert.NotNil(t, tlsConfig)
	})

	partial := []struct {
		name   string
		values map[string]any
		want   string
	}{
		{
			name:   "only cert file",
			values: map[string]any{talosconfig.KeyServeHTTPTLSCertFile.String(): files.certFile},
			want:   "partial serve.http.tls configuration",
		},
		{
			name: "peer lists without files",
			values: map[string]any{
				talosconfig.KeyServeHTTPTLSAllowedPeers.String(): []string{"core-backend"},
			},
			want: "partial serve.http.tls configuration",
		},
		{
			name:   "files without any peer",
			values: files.providerValues(nil, nil),
			want:   "peer allowlist is mandatory",
		},
		{
			name:   "peer in both lists",
			values: files.providerValues([]string{"core-backend"}, []string{"core-backend"}),
			want:   "exactly one",
		},
		{
			name: "missing server certificate file",
			values: func() map[string]any {
				v := files.providerValues([]string{"core-backend"}, nil)
				v[talosconfig.KeyServeHTTPTLSCertFile.String()] = filepath.Join(t.TempDir(), "missing.crt")
				return v
			}(),
			want: "load server certificate",
		},
		{
			name: "garbage client CA bundle",
			values: func() map[string]any {
				v := files.providerValues([]string{"core-backend"}, nil)
				v[talosconfig.KeyServeHTTPTLSClientCAFile.String()] = writeTestFile(t, t.TempDir(), "ca.crt", []byte("not a pem"))
				return v
			}(),
			want: "no certificates parsed",
		},
	}
	for _, tt := range partial {
		t.Run(tt.name+" fails closed", func(t *testing.T) {
			t.Parallel()
			_, tlsConfig, err := load(t, tt.values)
			require.Error(t, err)
			assert.Nil(t, tlsConfig)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestNormalizePeerList(t *testing.T) {
	t.Parallel()

	peers, err := normalizePeerList([]string{" Core-Backend ", "core-backend", "marketplace-data."},
		talosconfig.KeyServeHTTPTLSAllowedPeers)
	require.NoError(t, err)
	assert.Equal(t, []string{"core-backend", "marketplace-data"}, peers)

	_, err = normalizePeerList([]string{"core-backend", " "}, talosconfig.KeyServeHTTPTLSAllowedPeers)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "empty peer name")
}

func TestBuildClientHTTPClient(t *testing.T) {
	t.Parallel()
	files := newTLSTestFiles(t)
	dir := t.TempDir()
	certPEM, keyPEM, _ := files.peerCA.issue(t, []string{"core-backend"})
	certFile := writeTestFile(t, dir, "core-backend.crt", certPEM)
	keyFile := writeTestFile(t, dir, "core-backend.key", keyPEM)

	t.Run("unset keeps default client", func(t *testing.T) {
		t.Parallel()
		httpClient, err := buildClientHTTPClient("", "", "")
		require.NoError(t, err)
		assert.Nil(t, httpClient)
	})

	t.Run("cert without key fails", func(t *testing.T) {
		t.Parallel()
		_, err := buildClientHTTPClient(certFile, "", files.clientCAFile)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must be set together")
	})

	t.Run("full mTLS client", func(t *testing.T) {
		t.Parallel()
		httpClient, err := buildClientHTTPClient(certFile, keyFile, files.clientCAFile)
		require.NoError(t, err)
		require.NotNil(t, httpClient)
		transport, ok := httpClient.Transport.(*http.Transport)
		require.True(t, ok)
		require.NotNil(t, transport.TLSClientConfig)
		assert.Equal(t, uint16(tls.VersionTLS13), transport.TLSClientConfig.MinVersion)
		assert.Len(t, transport.TLSClientConfig.Certificates, 1)
		assert.NotNil(t, transport.TLSClientConfig.RootCAs)
	})

	t.Run("garbage CA bundle fails", func(t *testing.T) {
		t.Parallel()
		badCA := writeTestFile(t, t.TempDir(), "ca.crt", []byte("not a pem"))
		_, err := buildClientHTTPClient("", "", badCA)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no certificates parsed")
	})
}

// TestServeAdminMTLS runs the real admin server (ModeAdmin) behind mTLS and
// exercises the peer policy end to end, including the operator CLI. The
// allowed peer is issued by the second CA in the bundle and the verify-only
// peer by the first, proving multi-CA bundles work for both.
func TestServeAdminMTLS(t *testing.T) {
	files := newTLSTestFiles(t)
	dir := t.TempDir()

	coreCertPEM, coreKeyPEM, corePair := files.peerCA.issue(t, []string{"localhost", "core-backend"})
	coreCertFile := writeTestFile(t, dir, "core-backend.crt", coreCertPEM)
	coreKeyFile := writeTestFile(t, dir, "core-backend.key", coreKeyPEM)
	_, _, marketplacePair := files.serverCA.issue(t, []string{"marketplace-data"})
	_, _, roguePair := files.serverCA.issue(t, []string{"rogue-service"})
	_, _, wrongCAPair := newTestCA(t, "wrong-ca").issue(t, []string{"core-backend"})

	deps := newTestDeps(t, boot.ModeAdmin, configx.WithValues(
		files.providerValues([]string{"core-backend"}, []string{"marketplace-data"}),
	))

	ports, err := freeport.GetFreePorts(2)
	require.NoError(t, err)
	httpAddr := fmt.Sprintf("127.0.0.1:%d", ports[0])
	metricsAddr := fmt.Sprintf("127.0.0.1:%d", ports[1])

	httpServer, err := createHTTPServerWithMiddleware(t.Context(), httpAddr, deps)
	require.NoError(t, err)
	require.NotNil(t, httpServer.TLSConfig, "serve.http.tls must configure the listener TLS")
	metricsServer := createMetricsHTTPServer(metricsAddr, deps.HealthChecker, prometheus.NewRegistry())
	assert.Nil(t, metricsServer.TLSConfig, "metrics/health listener stays plaintext")

	ctx, cancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	go func() { errCh <- runServersWithErrGroup(ctx, deps, httpServer, metricsServer) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			assert.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Error("servers did not shut down")
		}
	})

	// Metrics/health listener answers plaintext HTTP (healthcheck path).
	plainClient := &http.Client{Timeout: 2 * time.Second}
	require.Eventually(t, func() bool {
		resp, err := plainClient.Get("http://" + metricsAddr + "/health/alive") //nolint:noctx // poll helper
		if err != nil {
			return false
		}
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode == http.StatusOK
	}, 10*time.Second, 50*time.Millisecond, "metrics health endpoint must answer plaintext")

	rootCAs := x509.NewCertPool()
	require.True(t, rootCAs.AppendCertsFromPEM(files.serverCA.pem))
	httpsClient := func(pair *tls.Certificate) *http.Client {
		tlsConfig := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			RootCAs:          rootCAs,
			ServerName:       "localhost",
		}
		if pair != nil {
			tlsConfig.Certificates = []tls.Certificate{*pair}
		}
		return &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConfig, DisableKeepAlives: true},
		}
	}
	baseURL := "https://localhost:" + fmt.Sprint(ports[0])
	post := func(client *http.Client, path, body string) (int, string, error) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = resp.Body.Close() }()
		respBody, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(respBody), nil
	}

	const mintPath = "/v2alpha1/admin/issuedApiKeys"
	const mintBody = `{"name":"mtls-test","actor_id":"user:1","scopes":["read"]}`

	// No client certificate: handshake is rejected.
	_, _, err = post(httpsClient(nil), mintPath, mintBody)
	require.Error(t, err, "no-cert handshake must be rejected")

	// Certificate from a CA outside the bundle: handshake is rejected, even
	// though its SAN names an allowed peer.
	_, _, err = post(httpsClient(&wrongCAPair), mintPath, mintBody)
	require.Error(t, err, "wrong-CA handshake must be rejected")

	// Valid certificate, unlisted SAN: 403.
	status, _, err := post(httpsClient(&roguePair), "/v2alpha1/admin/apiKeys:verify", `{"credential":"x"}`)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, status, "unlisted peer must be rejected")

	// Verify-only peer may not mint.
	status, _, err = post(httpsClient(&marketplacePair), mintPath, mintBody)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, status, "verify-only peer must not mint")

	// Allowed peer mints.
	status, body, err := post(httpsClient(&corePair), mintPath, mintBody)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, status, "allowed peer mint: %s", body)
	var mintResp struct {
		Secret string `json:"secret"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &mintResp))
	require.NotEmpty(t, mintResp.Secret)
	verifyBody := fmt.Sprintf(`{"credential":%q}`, mintResp.Secret)

	// Verify-only peer verifies and batch-verifies.
	status, body, err = post(httpsClient(&marketplacePair), "/v2alpha1/admin/apiKeys:verify", verifyBody)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status, "verify-only verify: %s", body)
	assert.Contains(t, body, `"is_valid":true`)

	status, body, err = post(httpsClient(&marketplacePair), "/v2alpha1/admin/apiKeys:batchVerify",
		fmt.Sprintf(`{"requests":[%s]}`, verifyBody))
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status, "verify-only batch verify: %s", body)
	assert.Contains(t, body, `"is_valid":true`)

	// Admin mode does not serve self-revoke at all; the peer check still
	// runs first for verify-only peers.
	status, _, err = post(httpsClient(&corePair), "/v2alpha1/apiKeys:selfRevoke", `{"credential":"x"}`)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, status, "serve admin must not serve self-revoke")
	status, _, err = post(httpsClient(&marketplacePair), "/v2alpha1/apiKeys:selfRevoke", `{"credential":"x"}`)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, status)

	// Operator CLI with --tls-* flags mints through the same listener.
	stdout, stderr, err := cmdx.ExecCtx(t.Context(), NewRoot(), nil,
		"--endpoint", baseURL,
		"--tls-cert", coreCertFile,
		"--tls-key", coreKeyFile,
		"--tls-ca", files.clientCAFile,
		"keys", "issue", "cli-mtls-key", "--actor", "user:cli", "--scopes", "read", "--format", "json")
	require.NoError(t, err, "CLI mint over mTLS: %s", stderr)
	assert.Contains(t, stdout, `"secret"`)

	// Operator CLI without a client certificate cannot connect.
	_, _, err = cmdx.ExecCtx(t.Context(), NewRoot(), nil,
		"--endpoint", baseURL,
		"--tls-ca", files.clientCAFile,
		"keys", "verify", mintResp.Secret)
	require.Error(t, err, "CLI without client certificate must fail the handshake")

	// Operator CLI with TALOS_TLS_* environment fallbacks verifies.
	t.Setenv(envClientTLSCertFile, coreCertFile)
	t.Setenv(envClientTLSKeyFile, coreKeyFile)
	t.Setenv(envClientTLSCAFile, files.clientCAFile)
	_, stderr, err = cmdx.ExecCtx(t.Context(), NewRoot(), nil,
		"--endpoint", baseURL, "keys", "verify", mintResp.Secret)
	require.NoError(t, err, "CLI verify via env TLS: %s", stderr)
	assert.Contains(t, stderr, "VALID")
}

// TestServePlaintextUnchanged proves the upstream plaintext behavior is
// preserved when serve.http.tls is unset: no TLSConfig and minting works
// over plain HTTP with no peer check.
func TestServePlaintextUnchanged(t *testing.T) {
	t.Parallel()
	deps := newTestDeps(t, boot.ModeAdmin)

	httpServer, err := createHTTPServerWithMiddleware(t.Context(), "127.0.0.1:0", deps)
	require.NoError(t, err)
	assert.Nil(t, httpServer.TLSConfig)

	ts := httptest.NewServer(httpServer.Handler)
	t.Cleanup(ts.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		ts.URL+"/v2alpha1/admin/issuedApiKeys",
		strings.NewReader(`{"name":"plain","actor_id":"user:1","scopes":["read"]}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := ts.Client().Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusCreated, resp.StatusCode, "plaintext mint: %s", body)
}
