package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var errHealthcheckUnhealthy = errors.New("healthcheck unhealthy")

// newHealthcheckCmd returns the container healthcheck command. The scratch
// image ships no shell or wget, so the binary probes its own plaintext
// metrics/health listener (4422) instead. The API listener (4420) requires
// an mTLS client certificate and is deliberately not probed here.
func newHealthcheckCmd() *cobra.Command {
	var url string
	var timeout time.Duration

	cmd := &cobra.Command{
		Use:   "healthcheck",
		Short: "Probe the local health endpoint and exit non-zero when unhealthy",
		Long: `Probe the local health endpoint and exit non-zero when unhealthy.

Intended as the container HEALTHCHECK for the scratch image, which contains
no shell or wget. By default it probes http://127.0.0.1:4422/health/alive,
deriving the port from METRICS_ADDR when that variable is set.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			target := url
			if target == "" {
				target = defaultHealthcheckURL()
			}
			return runHealthcheck(cmd.Context(), target, timeout)
		},
	}
	cmd.Flags().StringVar(&url, "url", "", "health endpoint URL (default http://127.0.0.1:4422/health/alive, port from METRICS_ADDR)")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Second, "probe timeout")
	return cmd
}

// defaultHealthcheckURL derives the probe URL from METRICS_ADDR
// (host:port, as set on the serve container) and falls back to the
// documented default metrics port.
func defaultHealthcheckURL() string {
	addr := strings.TrimSpace(os.Getenv("METRICS_ADDR"))
	if addr == "" {
		return "http://127.0.0.1:4422/health/alive"
	}
	host, port, found := strings.Cut(addr, ":")
	if !found || port == "" {
		return "http://127.0.0.1:4422/health/alive"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/health/alive"
}

func runHealthcheck(ctx context.Context, url string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req) // #nosec G704 -- operator-supplied local health probe URL, same trust as CLI flags
	if err != nil {
		return fmt.Errorf("healthcheck %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s status %d", errHealthcheckUnhealthy, url, resp.StatusCode)
	}
	return nil
}
