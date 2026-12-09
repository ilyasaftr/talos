package postgres

import (
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/talos/internal/dbutil"
	"github.com/ory/talos/internal/persistence/migrations"
)

// observerSpy records every observed query.
type observerSpy struct {
	mu         sync.Mutex
	operations []string
}

func (s *observerSpy) ObserveQuery(operation string, _ time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.operations = append(s.operations, operation)
}

func (s *observerSpy) observed() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.operations...)
}

func TestQueryOperation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		sql  string
		want string
	}{
		{
			name: "sqlc generated query",
			sql:  "-- name: GetIssuedAPIKey :one\nSELECT * FROM issued_api_keys WHERE key_id = $1",
			want: "GetIssuedAPIKey",
		},
		{
			name: "sqlc exec query",
			sql:  "-- name: DeleteImportedAPIKey :exec\nDELETE FROM imported_api_keys WHERE key_id = $1",
			want: "DeleteImportedAPIKey",
		},
		{
			name: "raw statement is unnamed",
			sql:  "INSERT INTO networks (id) VALUES ($1) ON CONFLICT DO NOTHING",
			want: "other",
		},
		{
			name: "empty name is unnamed",
			sql:  "-- name: \nSELECT 1",
			want: "other",
		},
		{
			name: "empty statement is unnamed",
			sql:  "",
			want: "other",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, queryOperation(tc.sql))
		})
	}
}

func TestQueryTracerReportsOperationName(t *testing.T) {
	t.Parallel()

	spy := &observerSpy{}
	tracer := &queryTracer{}
	tracer.setObserver(spy)

	ctx := tracer.TraceQueryStart(t.Context(), nil, pgx.TraceQueryStartData{
		SQL:  "-- name: GetIssuedAPIKey :one\nSELECT 1",
		Args: []any{"key-secret-looking-id"},
	})
	tracer.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{})

	assert.Equal(t, []string{"GetIssuedAPIKey"}, spy.observed(), "arguments and SQL text must never reach the observer")
}

func TestQueryTracerWithoutObserverIsNoop(t *testing.T) {
	t.Parallel()

	tracer := &queryTracer{}
	base := t.Context()

	ctx := tracer.TraceQueryStart(base, nil, pgx.TraceQueryStartData{SQL: "-- name: GetIssuedAPIKey :one"})
	assert.Equal(t, base, ctx, "no observer must not allocate a per-query context")
	assert.NotPanics(t, func() { tracer.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{}) })
}

func TestQueryTracerObserverSetAfterStartIsIgnored(t *testing.T) {
	t.Parallel()

	spy := &observerSpy{}
	tracer := &queryTracer{}
	ctx := tracer.TraceQueryStart(t.Context(), nil, pgx.TraceQueryStartData{SQL: "-- name: GetIssuedAPIKey :one"})
	tracer.setObserver(spy)
	tracer.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{})

	assert.Empty(t, spy.observed(), "a query that started unobserved must not be reported")
}

// TestDriverReportsQueryLatencyPerOperation runs real sqlc queries against PostgreSQL
// and checks that each is reported under its query name. It needs TEST_POSTGRES_DSN
// and migrates that database first.
func TestDriverReportsQueryLatencyPerOperation(t *testing.T) {
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN not set")
	}
	// The Makefile's DSN carries pool_mode, which the server and lib/pq reject as an unknown parameter.
	dsn = dbutil.StripPoolParams(dsn)
	migratePostgres(t, dsn)

	driver, err := NewDriver(dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = driver.Close() })

	ctx := t.Context()
	require.NoError(t, driver.Initialize(ctx))

	spy := &observerSpy{}
	driver.SetQueryObserver(spy)

	_, _ = driver.GetIssuedAPIKey(ctx, "missing-key-id")
	_, _ = driver.CountActiveAPIKeysUpTo(ctx, 10)

	operations := spy.observed()
	assert.Contains(t, operations, "GetIssuedAPIKey")
	assert.NotContains(t, operations, "", "every observed query must carry a name")
}

func migratePostgres(t *testing.T, dsn string) {
	t.Helper()
	fsys, driverName, err := migrations.GetMigrationsFSForDriver("postgres")
	require.NoError(t, err)
	source, err := iofs.New(fsys, driverName)
	require.NoError(t, err)
	m, err := migrate.NewWithSourceInstance("iofs", source, dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = m.Close() })
	if err := m.Up(); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		require.NoError(t, err)
	}
}
