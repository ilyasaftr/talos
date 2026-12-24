package cmd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/spf13/cobra"

	"github.com/ory/talos/internal/cnsa"
)

// Environment fallbacks for the client TLS flags. These are deliberately
// distinct from the server's SERVE_HTTP_TLS_* variables: a Talos server
// process and an operator CLI hold different identities, and reusing the
// server variables would make the CLI present the server's own certificate
// (which is not an allowed peer) when run inside the server container.
const (
	envClientTLSCertFile = "TALOS_TLS_CERT_FILE"
	envClientTLSKeyFile  = "TALOS_TLS_KEY_FILE"
	envClientTLSCAFile   = "TALOS_TLS_CA_FILE"
)

// clientHTTPClientKey carries the operator's mTLS HTTP client from the root
// command's PersistentPreRunE to the client commands through the context, so
// no package-level state is shared between command trees.
type clientHTTPClientKey struct{}

// prepareClientTLS builds the HTTP client for client commands (keys *, jwk
// get) from --tls-cert/--tls-key/--tls-ca or their TALOS_TLS_* environment
// fallbacks and stores it in the command context. Server, migration, and
// local key-generation commands are skipped: they never dial the API, and a
// stale operator TLS setting must not block them. With no TLS files set the
// SDK keeps its default plaintext client.
func prepareClientTLS(cmd *cobra.Command) error {
	if !isClientCommand(cmd) {
		return nil
	}

	certFile, err := clientTLSFlag(cmd, "tls-cert", envClientTLSCertFile)
	if err != nil {
		return err
	}
	keyFile, err := clientTLSFlag(cmd, "tls-key", envClientTLSKeyFile)
	if err != nil {
		return err
	}
	caFile, err := clientTLSFlag(cmd, "tls-ca", envClientTLSCAFile)
	if err != nil {
		return err
	}

	httpClient, err := buildClientHTTPClient(certFile, keyFile, caFile)
	if err != nil {
		return err
	}
	if httpClient != nil {
		cmd.SetContext(context.WithValue(cmd.Context(), clientHTTPClientKey{}, httpClient))
	}
	return nil
}

// isClientCommand reports whether cmd dials the Talos API.
func isClientCommand(cmd *cobra.Command) bool {
	parts := strings.Fields(cmd.CommandPath())
	if len(parts) < 2 {
		return false
	}
	switch parts[1] {
	case "keys":
		return true
	case "jwk":
		return len(parts) >= 3 && parts[2] == "get"
	default:
		return false
	}
}

// clientTLSFlag returns the flag value when the flag was set explicitly and
// the environment fallback otherwise.
func clientTLSFlag(cmd *cobra.Command, flag, env string) (string, error) {
	value, err := cmd.Flags().GetString(flag)
	if err != nil {
		return "", errors.Wrapf(err, "read --%s flag", flag)
	}
	if cmd.Flags().Changed(flag) {
		return strings.TrimSpace(value), nil
	}
	return strings.TrimSpace(os.Getenv(env)), nil
}

// buildClientHTTPClient returns an HTTP client presenting the given client
// certificate and trusting the given CA bundle, or (nil, nil) when no TLS
// files are configured. A certificate without its key (or vice versa) is an
// error; a CA bundle alone is valid for servers that require TLS but no
// client certificate. TLS 1.3 is the minimum, matching the server, and the
// endpoint host must match a SAN on the server certificate. Key
// establishment is pure ML-KEM-1024 only, matching the server.
func buildClientHTTPClient(certFile, keyFile, caFile string) (*http.Client, error) {
	if certFile == "" && keyFile == "" && caFile == "" {
		return nil, nil //nolint:nilnil // a nil client means "use the SDK default plaintext client"
	}
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("--tls-cert and --tls-key must be set together (or TALOS_TLS_CERT_FILE and TALOS_TLS_KEY_FILE)")
	}

	tlsConfig := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: cnsa.InternalTLSGroups(),
	}

	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, errors.Wrap(err, "load client certificate and key (--tls-cert/--tls-key)")
		}
		if err := cnsa.ValidateLeafCertificate(cert); err != nil {
			return nil, errors.Wrap(err, "client certificate must carry an ML-DSA-87 leaf")
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	if caFile != "" {
		caPEM, err := os.ReadFile(caFile) //nolint:gosec // operator-supplied CA path from --tls-ca/TALOS_TLS_CA_FILE; reading it is the point
		if err != nil {
			return nil, errors.Wrap(err, "read CA bundle (--tls-ca)")
		}
		rootCAs := x509.NewCertPool()
		if !rootCAs.AppendCertsFromPEM(caPEM) {
			return nil, errors.Errorf("no certificates parsed from CA bundle %s (--tls-ca)", caFile)
		}
		tlsConfig.RootCAs = rootCAs
	}

	transport := &http.Transport{}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}
	transport.TLSClientConfig = tlsConfig
	transport.ForceAttemptHTTP2 = true

	return &http.Client{Transport: transport}, nil
}

// httpClientFromContext returns the mTLS HTTP client prepared by
// prepareClientTLS, or nil when the operator configured no client TLS.
func httpClientFromContext(ctx context.Context) *http.Client {
	if ctx == nil {
		return nil
	}
	httpClient, _ := ctx.Value(clientHTTPClientKey{}).(*http.Client)
	return httpClient
}
