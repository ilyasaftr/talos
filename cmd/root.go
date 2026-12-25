package cmd

import (
	"fmt"
	"sync"

	"github.com/spf13/cobra"

	_ "github.com/ory/talos/internal/metrics" // Register Prometheus metrics
	"github.com/ory/talos/internal/version"

	"github.com/ory/x/cmdx"
)

var templatingOnce sync.Once

// NewRoot creates and returns the root command with all subcommands
func NewRoot() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "talos",
		Short: "High-performance multi-network API key service",
		Long: `API Key Service is a high-performance, multi-network service for managing
API keys with support for JWT tokens, JWKS, and various cryptographic algorithms.

It provides both admin and public APIs for comprehensive key management.`,
		Version:       fmt.Sprintf("%s (commit: %s, built: %s)", version.Version, version.Commit, version.BuildTime),
		SilenceErrors: true,
		SilenceUsage:  true,
		// Build the operator mTLS HTTP client for client commands from the
		// --tls-* flags. No-op for serve/migrate/local commands.
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return prepareClientTLS(cmd)
		},
	}

	// Enable usage templating for Example fields (only once to avoid data race)
	templatingOnce.Do(func() {
		cmdx.EnableUsageTemplating(rootCmd)
	})

	// Setup persistent flags
	rootCmd.PersistentFlags().String("config", "", "config file (default is $HOME/.talos.yaml or ./config.yaml)")
	rootCmd.PersistentFlags().StringP("endpoint", "e", "http://localhost:4420", "HTTP server base URL including scheme, e.g. http://host:port (for client commands)")
	rootCmd.PersistentFlags().String("tls-cert", "", "client certificate PEM file for mTLS to the server (for client commands; env TALOS_TLS_CERT_FILE)")
	rootCmd.PersistentFlags().String("tls-key", "", "client private key PEM file for mTLS to the server (for client commands; env TALOS_TLS_KEY_FILE)")
	rootCmd.PersistentFlags().String("tls-ca", "", "CA bundle PEM file to verify the server certificate (for client commands; env TALOS_TLS_CA_FILE)")

	// Add all subcommands
	rootCmd.AddCommand(newKeysCmd())
	rootCmd.AddCommand(newMigrateCmd())
	rootCmd.AddCommand(newServeRootCmd())
	rootCmd.AddCommand(newJWKCmd())
	rootCmd.AddCommand(newProxyCmd())
	rootCmd.AddCommand(newHealthcheckCmd())

	return rootCmd
}

// reviewed - @aeneasr - 2026-03-25
