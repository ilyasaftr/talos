package postgres

import (
	"crypto/tls"
	"strings"

	"github.com/XSAM/otelsql"
	"github.com/cockroachdb/errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"

	"github.com/ory/talos/internal/cnsa"
	"github.com/ory/talos/internal/dbutil"
)

// OpenDB opens an instrumented PostgreSQL connection. pgx accepts postgres://
// and postgresql:// connection URLs directly. tracer receives every query.
func OpenDB(dsn string, tracer pgx.QueryTracer) (*sqlx.DB, error) {
	dsn = strings.TrimPrefix(dsn, "postgresql://")
	if !strings.HasPrefix(dsn, "postgres://") {
		dsn = "postgres://" + dsn
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.Wrap(err, "parse database DSN")
	}
	if cfg.TLSConfig != nil {
		// Postgres ssl_groups is pinned to pure MLKEM1024; Go
		// defaults do not offer it, so pin the client explicitly.
		cfg.TLSConfig.MinVersion = tls.VersionTLS13
		cfg.TLSConfig.CurvePreferences = cnsa.InternalTLSGroups()
	}
	cfg.Tracer = tracer
	sqlDB := otelsql.OpenDB(stdlib.GetConnector(*cfg), dbutil.TraceOptions("postgresql")...)
	if _, err := otelsql.RegisterDBStatsMetrics(sqlDB, otelsql.WithAttributes(dbutil.DBSystemAttribute("postgresql"))); err != nil {
		_ = sqlDB.Close()
		return nil, errors.Wrap(err, "register DB stats metrics")
	}
	return sqlx.NewDb(sqlDB, "pgx"), nil
}
