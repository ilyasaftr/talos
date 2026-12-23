package cmd

import (
	"github.com/spf13/cobra"

	"github.com/ory/talos/commercial/config"
	"github.com/ory/talos/internal/boot"
)

// newServeAdminCmd creates the serve admin command.
func newServeAdminCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Run only the admin endpoints",
		Long: `Runs only the admin endpoints for API key and network management.

This mode is designed for internal tools, CI/CD, and operator workflows. It
exposes the full read/write management surface: API key creation, rotation,
revocation, verification, network management, and signing-key management.

Authentication: configure serve.http.tls (cert_file, key_file,
client_ca_file, allowed_peers, verify_only_peers) to require mTLS peer
certificates on this listener. Peers in allowed_peers get full admin access;
peers in verify_only_peers may only call the verify and batch-verify
endpoints; every other peer is rejected. Partial TLS configuration fails
startup.

WARNING: without serve.http.tls this command serves unauthenticated admin
endpoints over plaintext HTTP and logs a startup warning. In that mode you
are responsible for placing it behind a trusted network boundary that
authenticates and authorizes every admin request (for example, an IAM proxy,
mTLS gateway, or a reverse proxy with internal-only routing).

Never expose this server to the public internet. The metrics/health listener
(serve.metrics, default port 4422) always stays plaintext for healthchecks
and Prometheus; keep it off public interfaces.`,
		Example:      exampleCommandPath,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Read config flag at execution time (after flag parsing)
			configFile, _ := cmd.Flags().GetString("config")
			provider, err := config.NewProvider(cmd.Context(), configFile)
			if err != nil {
				return err
			}
			return runServe(cmd.Context(), provider, boot.ModeAdmin)
		},
	}

	return cmd
}

// reviewed - @aeneasr - 2026-03-25
