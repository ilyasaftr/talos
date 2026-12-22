// Package postgres provides PostgreSQL database driver implementation (OSS fork).
package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/gofrs/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/sqlc-dev/pqtype"
	"go.opentelemetry.io/otel/attribute"

	"github.com/ory/x/otelx"

	"github.com/ory/talos/internal/persistence"
	"github.com/ory/talos/internal/persistence/persistmodel"
	db "github.com/ory/talos/internal/persistence/sqlc/generated"
	dbpg "github.com/ory/talos/internal/persistence/sqlc/generatedpg"
	"github.com/ory/talos/internal/persistence/sqlutil"
	persistencetypes "github.com/ory/talos/internal/persistence/types"
	"github.com/ory/talos/internal/tracing"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

// networkID is the fixed NID for OSS — single-tenant with no network isolation.
//
//nolint:gochecknoglobals // single fixed NID for OSS, immutable after init
var networkID = uuid.Nil

// MaxBatchKeys caps imported-key batch inserts (Postgres supports large batches;
// keep a practical upper bound for request size).
const MaxBatchKeys = 5000

// Driver wraps sqlc postgres queries and returns the lingua-franca db.* types.
type Driver struct {
	conn   *sqlx.DB
	q      *dbpg.Queries
	tracer *queryTracer
}

// NewDriver creates a new PostgreSQL driver.
func NewDriver(dsn string) (*Driver, error) {
	if dsn == "" {
		return nil, errors.Errorf("DSN is required")
	}
	tracer := &queryTracer{}
	conn, err := OpenDB(dsn, tracer)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()
	return &Driver{conn: conn, q: dbpg.New(conn.DB), tracer: tracer}, nil
}

// SetQueryObserver reports the duration of every query to observer, labelled by
// sqlc query name. It may be called while queries are running.
func (d *Driver) SetQueryObserver(observer persistence.QueryObserver) {
	d.tracer.setObserver(observer)
}

func (d *Driver) withTx(ctx context.Context, fn func(*dbpg.Queries) error) error {
	tx, err := d.conn.BeginTx(ctx, nil)
	if err != nil {
		return errors.Wrap(err, "begin transaction")
	}
	if err := fn(d.q.WithTx(tx)); err != nil {
		_ = tx.Rollback()
		return err
	}
	return errors.Wrap(tx.Commit(), "commit transaction")
}

func mapIssuedSlice(in []dbpg.IssuedApiKey) []db.IssuedApiKey {
	out := make([]db.IssuedApiKey, len(in))
	for i := range in {
		out[i] = toIssued(in[i])
	}
	return out
}

func mapImportedSlice(in []dbpg.ImportedApiKey) []db.ImportedApiKey {
	out := make([]db.ImportedApiKey, len(in))
	for i := range in {
		out[i] = toImported(in[i])
	}
	return out
}

func ptrStringNull(v string) sql.NullString {
	return sqlutil.ToNullString(v)
}

func nullJSON(v json.RawMessage) pqtype.NullRawMessage {
	if v == nil {
		return pqtype.NullRawMessage{}
	}
	return pqtype.NullRawMessage{RawMessage: v, Valid: true}
}

func nullStringFromPtr(v *string) sql.NullString {
	if v == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: *v, Valid: true}
}

// CreateIssuedAPIKey creates a new API key.
func (d *Driver) CreateIssuedAPIKey(ctx context.Context, params persistencetypes.CreateIssuedAPIKeyParams) (result db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.CreateIssuedAPIKey", attribute.String("key_id", params.KeyID))
	defer otelx.End(span, &err)

	fields, err := params.PreparedFields()
	if err != nil {
		return db.IssuedApiKey{}, err
	}
	now := sqlutil.UTCNow()
	err = d.withTx(ctx, func(qtx *dbpg.Queries) error {
		row, txErr := qtx.CreateIssuedAPIKey(ctx, dbpg.CreateIssuedAPIKeyParams{
			NID: networkID, KeyID: params.KeyID, Name: params.Name, TokenPrefix: params.TokenPrefix,
			Version: 2, ActorID: ptrStringNull(params.ActorID), Scopes: fields.ScopesJSON,
			Status: int32(talosv2alpha1.KeyStatus_KEY_STATUS_ACTIVE), Metadata: fields.MetadataJSON,
			LastUsedAt: sql.NullTime{}, ExpiresAt: sqlutil.ToNullTime(params.ExpiresAt),
			RateLimitQuota: sqlutil.ToNullInt64(params.RateLimitQuota), RateLimitWindow: sqlutil.ToNullInt64(params.RateLimitWindow),
			AllowedCidrs: toNullRawMessage(sqlutil.NormalizeScopesJSON(params.AllowedCIDRs)),
			RequestID:    nullStringFromPtr(sqlutil.PtrOrNil(params.RequestID)), Visibility: params.Visibility,
			SecretHash: params.SecretHash, TokenKind: params.TokenKind,
			Policies:     sqlutil.NormalizeScopesJSON(params.Policies),
			CreatorID:    nullStringFromPtr(sqlutil.PtrOrNil(params.CreatorID)),
			CreatorName:  nullStringFromPtr(sqlutil.PtrOrNil(params.CreatorName)),
			CreatorEmail: nullStringFromPtr(sqlutil.PtrOrNil(params.CreatorEmail)),
			CreatedAt:    now, UpdatedAt: now,
		})
		if txErr != nil {
			return txErr
		}
		result = toIssued(row)
		return nil
	})
	return result, err
}

func (d *Driver) GetIssuedAPIKeyByRequestID(ctx context.Context, requestID string) (result db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetIssuedAPIKeyByRequestID", attribute.String("request_id", requestID))
	defer otelx.End(span, &err)
	row, err := d.q.GetIssuedAPIKeyByRequestID(ctx, networkID, nullStringFromPtr(sqlutil.PtrOrNil(requestID)))
	if err != nil {
		return db.IssuedApiKey{}, err
	}
	return toIssued(row), nil
}

func (d *Driver) GetIssuedAPIKey(ctx context.Context, keyID string) (result db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetIssuedAPIKey", attribute.String("key_id", keyID))
	defer otelx.End(span, &err)
	row, err := d.q.GetIssuedAPIKey(ctx, networkID, keyID)
	if err != nil {
		return db.IssuedApiKey{}, err
	}
	return toIssued(row), nil
}

func (d *Driver) GetIssuedAPIKeysBatch(ctx context.Context, keyIDs []string) (result []db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetIssuedAPIKeysBatch", attribute.Int("batch_size", len(keyIDs)))
	defer otelx.End(span, &err)
	if len(keyIDs) == 0 {
		return []db.IssuedApiKey{}, nil
	}
	query, args := sqlutil.BuildINQuery[dbpg.IssuedApiKey](sqlutil.DialectNumbered, "issued_api_keys", networkID, keyIDs)
	rows, err := sqlutil.QueryRows(ctx, d.conn, query, args, len(keyIDs), sqlutil.ScanRow[dbpg.IssuedApiKey])
	if err != nil {
		return nil, errors.Wrap(err, "batch query issued keys")
	}
	return mapIssuedSlice(rows), nil
}

func (d *Driver) GetActiveIssuedAPIKey(ctx context.Context, keyID string) (result db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetActiveIssuedAPIKey", attribute.String("key_id", keyID))
	defer otelx.End(span, &err)
	row, err := d.q.GetActiveIssuedAPIKey(ctx, networkID, keyID, int32(talosv2alpha1.KeyStatus_KEY_STATUS_ACTIVE))
	if err != nil {
		return db.IssuedApiKey{}, err
	}
	return toIssued(row), nil
}

func (d *Driver) RevokeIssuedAPIKey(ctx context.Context, params persistencetypes.RevokeIssuedAPIKeyParams) (err error) {
	ctx, span := tracing.Start(ctx, "persistence.RevokeIssuedAPIKey", attribute.String("key_id", params.KeyID))
	defer otelx.End(span, &err)
	now := sqlutil.UTCNow()
	return d.withTx(ctx, func(qtx *dbpg.Queries) error {
		return qtx.RevokeIssuedAPIKey(ctx, dbpg.RevokeIssuedAPIKeyParams{
			RevokedStatus: int32(talosv2alpha1.KeyStatus_KEY_STATUS_REVOKED), UpdatedAt: now,
			ExpiresAt: sqlutil.ToNullTime(params.ExpiresAt), RevocationReason: params.Reason,
			RevocationReasonText: nullStringFromPtr(sqlutil.PtrOrNil(params.Description)),
			NID:                  networkID, KeyID: params.KeyID,
		})
	})
}

func (d *Driver) RotateIssuedAPIKeyAtomic(ctx context.Context, oldKeyID string, mergeFunc func(db.IssuedApiKey) (persistencetypes.RotateIssuedAPIKeyParams, error)) (result persistencetypes.RotateIssuedAPIKeyResult, err error) {
	ctx, span := tracing.Start(ctx, "persistence.RotateIssuedAPIKeyAtomic", attribute.String("old_key_id", oldKeyID))
	defer otelx.End(span, &err)
	now := sqlutil.UTCNow()
	err = d.withTx(ctx, func(qtx *dbpg.Queries) error {
		oldRow, txErr := qtx.GetIssuedAPIKey(ctx, networkID, oldKeyID)
		if txErr != nil {
			return txErr
		}
		oldKey := toIssued(oldRow)
		if oldKey.Status != int32(talosv2alpha1.KeyStatus_KEY_STATUS_ACTIVE) {
			return persistencetypes.ErrKeyNotActive
		}
		result.OldKey = oldKey
		params, txErr := mergeFunc(oldKey)
		if txErr != nil {
			return txErr
		}
		fields, txErr := params.PreparedFields()
		if txErr != nil {
			return txErr
		}
		newRow, txErr := qtx.CreateIssuedAPIKey(ctx, dbpg.CreateIssuedAPIKeyParams{
			NID: networkID, KeyID: params.NewKeyID, Name: params.Name, TokenPrefix: params.TokenPrefix,
			Version: 2, ActorID: ptrStringNull(params.ActorID), Scopes: fields.ScopesJSON,
			Status: int32(talosv2alpha1.KeyStatus_KEY_STATUS_ACTIVE), Metadata: fields.MetadataJSON,
			LastUsedAt: sql.NullTime{}, ExpiresAt: sqlutil.ToNullTime(params.ExpiresAt),
			RateLimitQuota: sqlutil.ToNullInt64(params.RateLimitQuota), RateLimitWindow: sqlutil.ToNullInt64(params.RateLimitWindow),
			AllowedCidrs: toNullRawMessage(sqlutil.NormalizeScopesJSON(params.AllowedCIDRs)),
			Visibility:   params.Visibility,
			SecretHash:   params.SecretHash, TokenKind: params.TokenKind,
			Policies:     sqlutil.NormalizeScopesJSON(params.Policies),
			CreatorID:    nullStringFromPtr(sqlutil.PtrOrNil(params.CreatorID)),
			CreatorName:  nullStringFromPtr(sqlutil.PtrOrNil(params.CreatorName)),
			CreatorEmail: nullStringFromPtr(sqlutil.PtrOrNil(params.CreatorEmail)),
			CreatedAt:    now, UpdatedAt: now,
		})
		if txErr != nil {
			return txErr
		}
		result.NewKey = toIssued(newRow)
		newExpiresAt := sqlutil.CalculateRevocationExpiry(now, oldKey.ExpiresAt)
		rotatedText := "rotated: replaced by new key"
		txErr = qtx.RevokeIssuedAPIKey(ctx, dbpg.RevokeIssuedAPIKeyParams{
			RevokedStatus: int32(talosv2alpha1.KeyStatus_KEY_STATUS_REVOKED), UpdatedAt: now,
			ExpiresAt:            sqlutil.ToNullTime(newExpiresAt),
			RevocationReason:     int32(talosv2alpha1.RevocationReason_REVOCATION_REASON_SUPERSEDED),
			RevocationReasonText: sql.NullString{String: rotatedText, Valid: true},
			NID:                  networkID, KeyID: oldKeyID,
		})
		if txErr != nil {
			return txErr
		}
		result.OldKey.ExpiresAt = newExpiresAt
		return nil
	})
	return result, err
}

func (d *Driver) DeleteIssuedAPIKey(ctx context.Context, keyID string) (err error) {
	ctx, span := tracing.Start(ctx, "persistence.DeleteIssuedAPIKey", attribute.String("key_id", keyID))
	defer otelx.End(span, &err)
	return d.withTx(ctx, func(qtx *dbpg.Queries) error {
		return qtx.DeleteIssuedAPIKey(ctx, networkID, keyID)
	})
}

func (d *Driver) ListIssuedAPIKeysByNetwork(ctx context.Context, actorID string, statusFilter int32, cursorKeyID string, limit int64) (result []db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.ListIssuedAPIKeysByNetwork", attribute.Int64("limit", limit))
	defer otelx.End(span, &err)
	rows, err := d.q.ListIssuedAPIKeysByNetwork(ctx, dbpg.ListIssuedAPIKeysByNetworkParams{
		NID: networkID, ActorID: nullString(actorID), StatusFilter: nullableStatus(statusFilter),
		CursorKeyID: nullString(cursorKeyID), PageLimit: int32(limit), //nolint:gosec // limit is bounded by pagination
	})
	if err != nil {
		return nil, err
	}
	return mapIssuedSlice(rows), nil
}

func (d *Driver) UpdateIssuedAPIKeyLastUsed(ctx context.Context, keyID string) (err error) {
	ctx, span := tracing.Start(ctx, "persistence.UpdateIssuedAPIKeyLastUsed", attribute.String("key_id", keyID))
	defer otelx.End(span, &err)
	now := sqlutil.UTCNow()
	return d.withTx(ctx, func(qtx *dbpg.Queries) error {
		return qtx.UpdateIssuedAPIKeyLastUsed(ctx, sqlutil.ToNullTime(&now), networkID, keyID)
	})
}

func (d *Driver) UpdateImportedAPIKeyLastUsed(ctx context.Context, keyID string) (err error) {
	ctx, span := tracing.Start(ctx, "persistence.UpdateImportedAPIKeyLastUsed", attribute.String("key_id", keyID))
	defer otelx.End(span, &err)
	now := sqlutil.UTCNow()
	return d.withTx(ctx, func(qtx *dbpg.Queries) error {
		return qtx.UpdateImportedAPIKeyLastUsed(ctx, sqlutil.ToNullTime(&now), networkID, keyID)
	})
}

func (d *Driver) BatchUpdateIssuedAPIKeyLastUsed(ctx context.Context, keyIDs []string) (err error) {
	ctx, span := tracing.Start(ctx, "persistence.BatchUpdateIssuedAPIKeyLastUsed", attribute.Int("batch_size", len(keyIDs)))
	defer otelx.End(span, &err)
	if len(keyIDs) == 0 {
		return nil
	}
	now := sqlutil.UTCNow()
	query, args := sqlutil.BuildINUpdateQuery(sqlutil.DialectNumbered, "issued_api_keys", now, networkID, keyIDs)
	_, err = d.conn.ExecContext(ctx, query, args...)
	return err
}

func (d *Driver) BatchUpdateImportedAPIKeyLastUsed(ctx context.Context, keyIDs []string) (err error) {
	ctx, span := tracing.Start(ctx, "persistence.BatchUpdateImportedAPIKeyLastUsed", attribute.Int("batch_size", len(keyIDs)))
	defer otelx.End(span, &err)
	if len(keyIDs) == 0 {
		return nil
	}
	now := sqlutil.UTCNow()
	query, args := sqlutil.BuildINUpdateQuery(sqlutil.DialectNumbered, "imported_api_keys", now, networkID, keyIDs)
	_, err = d.conn.ExecContext(ctx, query, args...)
	return err
}

func (d *Driver) UpdateIssuedAPIKeyMetadata(ctx context.Context, params persistencetypes.UpdateIssuedAPIKeyParams) (result db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.UpdateIssuedAPIKeyMetadata", attribute.String("key_id", params.KeyID))
	defer otelx.End(span, &err)
	fields, err := params.PreparedFields()
	if err != nil {
		return db.IssuedApiKey{}, err
	}
	now := sqlutil.UTCNow()
	expiresSet := int64(0)
	if params.ExpiresAtSet {
		expiresSet = 1
	}
	row, err := d.q.UpdateIssuedAPIKey(ctx, dbpg.UpdateIssuedAPIKeyParams{
		UpdateName: ptrStringNull(params.Name), UpdateScopes: nullJSON(fields.JSONScopes()),
		UpdateMetadata: nullJSON(fields.JSONMetadata()), UpdateRateLimitQuota: sqlutil.ToNullInt64(params.RateLimitQuota),
		UpdateRateLimitWindow: sqlutil.ToNullInt64(params.RateLimitWindow),
		UpdateAllowedCidrs:    nullJSON(fields.JSONAllowedCIDRs()), UpdatePolicies: nullJSON(params.Policies),
		UpdateExpiresAtSet: expiresSet, UpdateExpiresAt: sqlutil.ToNullTime(params.ExpiresAt),
		UpdatedAt: now, NID: networkID, KeyID: params.KeyID,
	})
	if err != nil {
		return db.IssuedApiKey{}, err
	}
	return toIssued(row), nil
}

func (d *Driver) GetExpiredIssuedAPIKeys(ctx context.Context, limit int32) (result []db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetExpiredIssuedAPIKeys", attribute.Int("batch_size", int(limit)))
	defer otelx.End(span, &err)
	rows, err := d.q.GetExpiredIssuedAPIKeys(ctx, networkID, int32(talosv2alpha1.KeyStatus_KEY_STATUS_ACTIVE), limit)
	if err != nil {
		return nil, err
	}
	return mapIssuedSlice(rows), nil
}

func (d *Driver) CountActiveAPIKeysUpTo(ctx context.Context, limit int64) (count int64, err error) {
	ctx, span := tracing.Start(ctx, "persistence.CountActiveAPIKeysUpTo", attribute.Int64("limit", limit))
	defer otelx.End(span, &err)
	if limit <= 0 {
		return 0, nil
	}
	activeStatus := int32(talosv2alpha1.KeyStatus_KEY_STATUS_ACTIVE)
	issued, err := d.q.ListActiveIssuedKeyIDsBounded(ctx, networkID, activeStatus, int32(limit)) //nolint:gosec // limit is bounded
	if err != nil {
		return 0, errors.WithStack(err)
	}
	issuedCount := int64(len(issued))
	if issuedCount >= limit {
		return limit, nil
	}
	imported, err := d.q.ListActiveImportedKeyIDsBounded(ctx, networkID, activeStatus, int32(limit-issuedCount)) //nolint:gosec
	if err != nil {
		return 0, errors.WithStack(err)
	}
	return issuedCount + int64(len(imported)), nil
}

func (d *Driver) ExpireIssuedAPIKeys(ctx context.Context, limit int32) (rowsAffected int64, err error) {
	ctx, span := tracing.Start(ctx, "persistence.ExpireIssuedAPIKeys", attribute.Int("batch_size", int(limit)))
	defer otelx.End(span, &err)
	now := sqlutil.UTCNow()
	res, err := d.q.ExpireIssuedAPIKeys(ctx, dbpg.ExpireIssuedAPIKeysParams{
		ExpiredStatus: int32(talosv2alpha1.KeyStatus_KEY_STATUS_EXPIRED), UpdatedAt: now,
		NetworkID: networkID, ActiveStatus: int32(talosv2alpha1.KeyStatus_KEY_STATUS_ACTIVE), BatchLimit: limit,
	})
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (d *Driver) CreateImportedAPIKey(ctx context.Context, params persistencetypes.CreateImportedKeyParams) (result db.ImportedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.CreateImportedAPIKey", attribute.String("key_id", params.KeyID))
	defer otelx.End(span, &err)
	fields := params.PreparedFields()
	now := sqlutil.UTCNow()
	err = d.withTx(ctx, func(qtx *dbpg.Queries) error {
		row, txErr := qtx.CreateImportedAPIKey(ctx, dbpg.CreateImportedAPIKeyParams{
			NID: networkID, KeyID: params.KeyID, ActorID: ptrStringNull(params.ActorID), Name: params.Name,
			Scopes: fields.ScopesJSON, Metadata: fields.MetadataJSON, Status: params.Status,
			ExpiresAt: sqlutil.ToNullTime(params.ExpiresAt), RateLimitQuota: sqlutil.ToNullInt64(params.RateLimitQuota),
			RateLimitWindow: sqlutil.ToNullInt64(params.RateLimitWindow),
			AllowedCidrs:    toNullRawMessage(sqlutil.NormalizeScopesJSON(params.AllowedCIDRs)),
			RequestID:       nullStringFromPtr(sqlutil.PtrOrNil(params.RequestID)), Visibility: params.Visibility,
			TokenKind:    params.TokenKind,
			Policies:     sqlutil.NormalizeScopesJSON(params.Policies),
			CreatorID:    nullStringFromPtr(sqlutil.PtrOrNil(params.CreatorID)),
			CreatorName:  nullStringFromPtr(sqlutil.PtrOrNil(params.CreatorName)),
			CreatorEmail: nullStringFromPtr(sqlutil.PtrOrNil(params.CreatorEmail)),
			CreatedAt:    now, UpdatedAt: now,
		})
		if txErr != nil {
			return txErr
		}
		result = toImported(row)
		return nil
	})
	return result, err
}

func buildBatchInsertImportedKeysQuery(nid uuid.UUID, keys []persistmodel.BatchCreateImportedAPIKeyInput, now time.Time) (string, []any) {
	var b strings.Builder
	b.WriteString("INSERT INTO imported_api_keys (nid, key_id, actor_id, name, scopes, metadata, status, expires_at, rate_limit_quota, rate_limit_window, allowed_cidrs, visibility, request_id, token_kind, policies, creator_id, creator_name, creator_email, created_at, updated_at) VALUES ")
	args := make([]any, 0, len(keys)*20)
	argN := 1
	for i, key := range keys {
		if i > 0 {
			b.WriteString(", ")
		}
		placeholders := make([]string, 20)
		for j := range 20 {
			placeholders[j] = fmt.Sprintf("$%d", argN)
			argN++
		}
		b.WriteString("(" + strings.Join(placeholders, ", ") + ")")
		args = append(args, nid, key.KeyID, sqlutil.PtrOrNil(key.ActorID), key.Name,
			sqlutil.NormalizeScopesJSON(key.Scopes), sqlutil.NormalizeMetadata(key.Metadata),
			int32(talosv2alpha1.KeyStatus_KEY_STATUS_ACTIVE), key.ExpiresAt, key.RateLimitQuota, key.RateLimitWindow,
			sqlutil.NormalizeScopesJSON(key.AllowedCIDRs), key.Visibility, sqlutil.PtrOrNil(key.RequestID),
			key.TokenKind, sqlutil.NormalizeScopesJSON(key.Policies), sqlutil.PtrOrNil(key.CreatorID),
			sqlutil.PtrOrNil(key.CreatorName), sqlutil.PtrOrNil(key.CreatorEmail), now, now)
	}
	b.WriteString(" ON CONFLICT (nid, key_id) DO NOTHING RETURNING nid, key_id, name, actor_id, scopes, status, metadata, last_used_at, expires_at, created_at, updated_at, rate_limit_quota, rate_limit_window, revocation_reason, revocation_reason_text, allowed_cidrs, request_id, visibility, token_kind, policies, creator_id, creator_name, creator_email")
	return b.String(), args
}

func (d *Driver) CreateImportedAPIKeysBatch(ctx context.Context, keys []persistmodel.BatchCreateImportedAPIKeyInput) (result persistmodel.BatchCreateImportedAPIKeysResult, err error) {
	ctx, span := tracing.Start(ctx, "persistence.CreateImportedAPIKeysBatch", attribute.Int("batch_size", len(keys)))
	defer otelx.End(span, &err)
	if len(keys) > MaxBatchKeys {
		return persistmodel.BatchCreateImportedAPIKeysResult{}, errors.Errorf("batch size %d exceeds limit of %d keys", len(keys), MaxBatchKeys)
	}
	result = persistmodel.BatchCreateImportedAPIKeysResult{
		Inserted: make(map[string]db.ImportedApiKey, len(keys)),
		Existing: make(map[string]struct{}, len(keys)),
	}
	if len(keys) == 0 {
		return result, nil
	}
	keyIDs := make([]string, len(keys))
	for i, key := range keys {
		keyIDs[i] = key.KeyID
	}
	tx, err := d.conn.BeginTx(ctx, nil)
	if err != nil {
		return persistmodel.BatchCreateImportedAPIKeysResult{}, errors.Wrap(err, "begin transaction")
	}
	txErr := func() error {
		now := sqlutil.UTCNow()
		insertQuery, insertArgs := buildBatchInsertImportedKeysQuery(networkID, keys, now)
		rows, qerr := tx.QueryContext(ctx, insertQuery, insertArgs...)
		if qerr != nil {
			return qerr
		}
		defer rows.Close()
		for rows.Next() {
			row, serr := sqlutil.ScanRow[dbpg.ImportedApiKey](rows)
			if serr != nil {
				return errors.Wrap(serr, "scan inserted imported key")
			}
			result.Inserted[row.KeyID] = toImported(row)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		conflictIDs := make([]string, 0, len(keyIDs))
		for _, id := range keyIDs {
			if _, inserted := result.Inserted[id]; !inserted {
				conflictIDs = append(conflictIDs, id)
			}
		}
		if len(conflictIDs) == 0 {
			return nil
		}
		query, args := sqlutil.BuildINQuery[dbpg.ImportedApiKey](sqlutil.DialectNumbered, "imported_api_keys", networkID, conflictIDs)
		existingRows, err := sqlutil.QueryRows(ctx, tx, query, args, len(conflictIDs), sqlutil.ScanRow[dbpg.ImportedApiKey])
		if err != nil {
			return err
		}
		for _, row := range existingRows {
			result.Existing[row.KeyID] = struct{}{}
		}
		return nil
	}()
	if txErr != nil {
		_ = tx.Rollback()
		err = txErr
	} else {
		err = errors.Wrap(tx.Commit(), "commit transaction")
	}
	if err != nil {
		return persistmodel.BatchCreateImportedAPIKeysResult{}, errors.Wrap(err, "batch create imported API keys")
	}
	return result, err
}

func (d *Driver) GetImportedAPIKeyByHash(ctx context.Context, keyID string) (result db.ImportedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetImportedAPIKeyByHash", attribute.String("key_id", keyID))
	defer otelx.End(span, &err)
	row, err := d.q.GetImportedAPIKeyByHash(ctx, networkID, keyID)
	if err != nil {
		return db.ImportedApiKey{}, err
	}
	return toImported(row), nil
}

func (d *Driver) GetImportedAPIKeysBatch(ctx context.Context, hashes []string) (result []db.ImportedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetImportedAPIKeysBatch", attribute.Int("batch_size", len(hashes)))
	defer otelx.End(span, &err)
	if len(hashes) == 0 {
		return []db.ImportedApiKey{}, nil
	}
	query, args := sqlutil.BuildINQuery[dbpg.ImportedApiKey](sqlutil.DialectNumbered, "imported_api_keys", networkID, hashes)
	rows, err := sqlutil.QueryRows(ctx, d.conn, query, args, len(hashes), sqlutil.ScanRow[dbpg.ImportedApiKey])
	if err != nil {
		return nil, errors.Wrap(err, "batch query imported keys")
	}
	return mapImportedSlice(rows), nil
}

func (d *Driver) GetImportedAPIKeyByRequestID(ctx context.Context, requestID string) (result db.ImportedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetImportedAPIKeyByRequestID", attribute.String("request_id", requestID))
	defer otelx.End(span, &err)
	row, err := d.q.GetImportedAPIKeyByRequestID(ctx, networkID, nullStringFromPtr(sqlutil.PtrOrNil(requestID)))
	if err != nil {
		return db.ImportedApiKey{}, err
	}
	return toImported(row), nil
}

func (d *Driver) ListImportedAPIKeys(ctx context.Context, status int32, actorID, cursorKeyID string, limit int64) (result []db.ImportedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.ListImportedAPIKeys", attribute.Int64("limit", limit))
	defer otelx.End(span, &err)
	rows, err := d.q.ListImportedAPIKeys(ctx, dbpg.ListImportedAPIKeysParams{
		NID: networkID, ActorID: nullString(actorID), Status: nullableStatus(status),
		CursorKeyID: nullString(cursorKeyID), PageLimit: int32(limit), //nolint:gosec // limit is bounded
	})
	if err != nil {
		return nil, err
	}
	return mapImportedSlice(rows), nil
}

func (d *Driver) UpdateImportedAPIKeyMetadata(ctx context.Context, params persistencetypes.UpdateImportedKeyParams) (result db.ImportedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.UpdateImportedAPIKeyMetadata", attribute.String("key_id", params.KeyID))
	defer otelx.End(span, &err)
	fields, err := params.PreparedFields()
	if err != nil {
		return db.ImportedApiKey{}, err
	}
	now := sqlutil.UTCNow()
	expiresSet := int64(0)
	if params.ExpiresAtSet {
		expiresSet = 1
	}
	row, err := d.q.UpdateImportedAPIKeyMetadata(ctx, dbpg.UpdateImportedAPIKeyMetadataParams{
		UpdateName: ptrStringNull(params.Name), UpdateScopes: nullJSON(fields.JSONScopes()),
		UpdateMetadata: nullJSON(fields.JSONMetadata()), UpdateRateLimitQuota: sqlutil.ToNullInt64(params.RateLimitQuota),
		UpdateRateLimitWindow: sqlutil.ToNullInt64(params.RateLimitWindow),
		UpdateAllowedCidrs:    nullJSON(fields.JSONAllowedCIDRs()), UpdatePolicies: nullJSON(params.Policies),
		UpdateExpiresAtSet: expiresSet, UpdateExpiresAt: sqlutil.ToNullTime(params.ExpiresAt),
		UpdatedAt: now, NID: networkID, KeyID: params.KeyID,
	})
	if err != nil {
		return db.ImportedApiKey{}, err
	}
	return toImported(row), nil
}

func (d *Driver) RevokeImportedAPIKey(ctx context.Context, params persistencetypes.RevokeImportedKeyParams) (result db.ImportedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.RevokeImportedAPIKey", attribute.String("key_id", params.KeyID))
	defer otelx.End(span, &err)
	now := sqlutil.UTCNow()
	err = d.withTx(ctx, func(qtx *dbpg.Queries) error {
		row, txErr := qtx.RevokeImportedAPIKey(ctx, dbpg.RevokeImportedAPIKeyParams{
			RevokedStatus: int32(talosv2alpha1.KeyStatus_KEY_STATUS_REVOKED), UpdatedAt: now,
			ExpiresAt: sqlutil.ToNullTime(params.ExpiresAt), RevocationReason: params.Reason,
			RevocationReasonText: nullStringFromPtr(sqlutil.PtrOrNil(params.Description)),
			NID:                  networkID, KeyID: params.KeyID,
		})
		if txErr != nil {
			return txErr
		}
		result = toImported(row)
		return nil
	})
	return result, err
}

func (d *Driver) DeleteImportedAPIKey(ctx context.Context, keyID string) (err error) {
	ctx, span := tracing.Start(ctx, "persistence.DeleteImportedAPIKey", attribute.String("key_id", keyID))
	defer otelx.End(span, &err)
	return d.withTx(ctx, func(qtx *dbpg.Queries) error {
		return qtx.DeleteImportedAPIKey(ctx, networkID, keyID)
	})
}

// GetIssuedAPIKeyBySecretHash retrieves an issued key by token hash.
func (d *Driver) GetIssuedAPIKeyBySecretHash(ctx context.Context, secretHash string) (result db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetIssuedAPIKeyBySecretHash")
	defer otelx.End(span, &err)
	row, err := d.q.GetIssuedAPIKeyBySecretHash(ctx, networkID, secretHash)
	if err != nil {
		return db.IssuedApiKey{}, err
	}
	return toIssued(row), nil
}

// GetIssuedAPIKeysBatchBySecretHash retrieves issued keys by token hashes.
func (d *Driver) GetIssuedAPIKeysBatchBySecretHash(ctx context.Context, secretHashes []string) (result []db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.GetIssuedAPIKeysBatchBySecretHash", attribute.Int("batch_size", len(secretHashes)))
	defer otelx.End(span, &err)
	if len(secretHashes) == 0 {
		return []db.IssuedApiKey{}, nil
	}
	query, args := sqlutil.BuildINQueryColumn[dbpg.IssuedApiKey](sqlutil.DialectNumbered, "issued_api_keys", "secret_hash", networkID, secretHashes)
	rows, err := sqlutil.QueryRows(ctx, d.conn, query, args, len(secretHashes), sqlutil.ScanRow[dbpg.IssuedApiKey])
	if err != nil {
		return nil, errors.Wrap(err, "batch query issued keys by secret hash")
	}
	return mapIssuedSlice(rows), nil
}

// ListIssuedAPIKeysByOrganization lists keys bound to an organization.
func (d *Driver) ListIssuedAPIKeysByOrganization(ctx context.Context, organizationID string, statusFilter int32, cursorKeyID string, limit int64) (result []db.IssuedApiKey, err error) {
	ctx, span := tracing.Start(ctx, "persistence.ListIssuedAPIKeysByOrganization", attribute.Int64("limit", limit))
	defer otelx.End(span, &err)
	rows, err := d.q.ListIssuedAPIKeysByOrganization(ctx, dbpg.ListIssuedAPIKeysByOrganizationParams{
		NID: networkID, OrganizationID: nullString(organizationID),
		StatusFilter: nullableStatus(statusFilter), CursorKeyID: nullString(cursorKeyID),
		PageLimit: int32(limit), //nolint:gosec // limit is bounded by pagination
	})
	if err != nil {
		return nil, err
	}
	return mapIssuedSlice(rows), nil
}

func (d *Driver) Close() error                   { return d.conn.Close() }
func (d *Driver) Ping(ctx context.Context) error { return d.conn.PingContext(ctx) }
func (d *Driver) DB() *sql.DB                    { return d.conn.DB }
func (d *Driver) DriverName() string             { return "postgres" }

func (d *Driver) Initialize(ctx context.Context) error {
	return d.InitializeNetwork(ctx, networkID.String())
}

func (d *Driver) InitializeNetwork(ctx context.Context, nid string) error {
	now := sqlutil.UTCNow()
	_, err := d.conn.ExecContext(
		ctx,
		`INSERT INTO networks (id, created_at, updated_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		nid, now, now,
	)
	if err != nil {
		return errors.Wrap(err, "create network")
	}
	return nil
}
