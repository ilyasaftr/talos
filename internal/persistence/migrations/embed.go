// Package migrations provides embedded SQL migration files for SQLite and PostgreSQL (OSS fork).
package migrations

import (
	"embed"
	"io/fs"
	"strings"

	"github.com/cockroachdb/errors"
)

// Database driver names (constants for goconst linter)
const (
	DriverSQLite      = "sqlite"
	DriverSQLite3     = "sqlite3"
	DriverPostgres    = "postgres"
	DriverPostgreSQL  = "postgresql"
	DriverMySQL       = "mysql"
	DriverCockroach   = "cockroach"
	DriverCockroachDB = "cockroachdb"
)

// SQLite migrations (upstream OSS)
//
//go:embed sqlite/*.sql
var sqliteFS embed.FS

// PostgreSQL migrations (OSS fork)
//
//go:embed postgres/*.sql
var postgresFS embed.FS

// GetMigrationsFS returns the migrations filesystem based on database URL.
// OSS fork supports SQLite and PostgreSQL.
func GetMigrationsFS(databaseURL string) (fs.FS, string, error) {
	lower := strings.ToLower(databaseURL)
	switch {
	case strings.HasPrefix(lower, "postgres://"), strings.HasPrefix(lower, "postgresql://"):
		return postgresFS, DriverPostgres, nil
	case strings.HasPrefix(lower, "sqlite3://"),
		strings.HasPrefix(lower, "sqlite://"),
		strings.Contains(databaseURL, ".db"),
		databaseURL == ":memory:":
		return sqliteFS, DriverSQLite, nil
	default:
		return nil, "", errors.Errorf("unsupported database URL %q; OSS edition supports SQLite and PostgreSQL", databaseURL)
	}
}

// GetMigrationsFSForDriver returns migrations for a specific database driver.
func GetMigrationsFSForDriver(driver string) (fs.FS, string, error) {
	switch driver {
	case DriverSQLite, DriverSQLite3:
		return sqliteFS, DriverSQLite, nil
	case DriverPostgres, DriverPostgreSQL:
		return postgresFS, DriverPostgres, nil
	default:
		return nil, "", errors.Errorf("unsupported driver %q; OSS edition supports SQLite and PostgreSQL", driver)
	}
}
