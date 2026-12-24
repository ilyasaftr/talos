package cache

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedisTLSConfigPartialClientCertFails(t *testing.T) {
	_, err := (&Config{RedisTLSCertFile: "cert.pem"}).RedisTLSConfig()
	require.ErrorContains(t, err, "must be set together")
	_, err = (&Config{RedisTLSKeyFile: "key.pem"}).RedisTLSConfig()
	require.ErrorContains(t, err, "must be set together")
}

func TestRedisTLSConfigCAFile(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(ca, []byte("not a pem"), 0o600))
	_, err := (&Config{RedisTLSCAFile: ca}).RedisTLSConfig()
	require.ErrorContains(t, err, "no certificates")

	cfg, err := (&Config{}).RedisTLSConfig()
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024}, cfg.CurvePreferences)
	assert.Empty(t, cfg.Certificates)
}
