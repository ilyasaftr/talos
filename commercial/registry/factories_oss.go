// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

//go:build !commercial

package registry

import (
	"context"

	"github.com/ory/talos/internal/persistence"
	"github.com/ory/talos/internal/persistence/postgres"
)

// DatabaseDriverFactories returns database driver factories for initialization.
// This OSS fork registers PostgreSQL alongside the built-in SQLite path.
func DatabaseDriverFactories() map[string]persistence.Factory {
	pg := func(_ context.Context, dsn string) (persistence.Persister, error) {
		return postgres.NewDriver(dsn)
	}
	return map[string]persistence.Factory{
		"postgres":    pg,
		"postgresql":  pg,
	}
}
