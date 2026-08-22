package postgres

import (
	"strings"

	"github.com/XSAM/otelsql"
	"github.com/cockroachdb/errors"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx driver for database/sql; required for sqlx Open
	"github.com/jmoiron/sqlx"

	"github.com/ory/talos/internal/dbutil"
)

// OpenDB opens an instrumented PostgreSQL connection. pgx accepts postgres://
// and postgresql:// connection URLs directly.
func OpenDB(dsn string) (*sqlx.DB, error) {
	dsn = strings.TrimPrefix(dsn, "postgresql://")
	if !strings.HasPrefix(dsn, "postgres://") {
		dsn = "postgres://" + dsn
	}
	sqlDB, err := otelsql.Open("pgx", dsn, dbutil.TraceOptions("postgresql")...)
	if err != nil {
		return nil, errors.Wrap(err, "open database")
	}
	if _, err := otelsql.RegisterDBStatsMetrics(sqlDB, otelsql.WithAttributes(dbutil.DBSystemAttribute("postgresql"))); err != nil {
		_ = sqlDB.Close()
		return nil, errors.Wrap(err, "register DB stats metrics")
	}
	return sqlx.NewDb(sqlDB, "pgx"), nil
}
