// Package postgres provides PostgreSQL database persistence.
package postgres

import (
	"database/sql"
	"encoding/json"

	"github.com/sqlc-dev/pqtype"

	db "github.com/ory/talos/internal/persistence/sqlc/generated"
	dbpg "github.com/ory/talos/internal/persistence/sqlc/generatedpg"
	"github.com/ory/talos/internal/persistence/sqlutil"
)

func toIssued(v dbpg.IssuedApiKey) db.IssuedApiKey {
	return db.IssuedApiKey{NID: v.NID, KeyID: v.KeyID, Name: v.Name, TokenPrefix: v.TokenPrefix, Version: int64(v.Version), ActorID: sqlutil.NullStringPtr(v.ActorID), Scopes: v.Scopes, Status: v.Status, Metadata: v.Metadata, LastUsedAt: sqlutil.NullTimePtr(v.LastUsedAt), ExpiresAt: sqlutil.NullTimePtr(v.ExpiresAt), CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt, RateLimitQuota: sqlutil.NullInt64Ptr(v.RateLimitQuota), RateLimitWindow: sqlutil.NullInt64Ptr(v.RateLimitWindow), RevocationReason: v.RevocationReason, RevocationReasonText: sqlutil.NullStringPtr(v.RevocationReasonText), AllowedCidrs: nullRawMessage(v.AllowedCidrs), RequestID: sqlutil.NullStringPtr(v.RequestID), Visibility: v.Visibility, SecretHash: v.SecretHash, TokenKind: int64(v.TokenKind), Policies: v.Policies, CreatorID: sqlutil.NullStringPtr(v.CreatorID), CreatorName: sqlutil.NullStringPtr(v.CreatorName), CreatorEmail: sqlutil.NullStringPtr(v.CreatorEmail)}
}

func toImported(v dbpg.ImportedApiKey) db.ImportedApiKey {
	return db.ImportedApiKey{NID: v.NID, KeyID: v.KeyID, Name: v.Name, ActorID: sqlutil.NullStringPtr(v.ActorID), Scopes: v.Scopes, Status: v.Status, Metadata: v.Metadata, LastUsedAt: sqlutil.NullTimePtr(v.LastUsedAt), ExpiresAt: sqlutil.NullTimePtr(v.ExpiresAt), CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt, RateLimitQuota: sqlutil.NullInt64Ptr(v.RateLimitQuota), RateLimitWindow: sqlutil.NullInt64Ptr(v.RateLimitWindow), RevocationReason: v.RevocationReason, RevocationReasonText: sqlutil.NullStringPtr(v.RevocationReasonText), AllowedCidrs: nullRawMessage(v.AllowedCidrs), RequestID: sqlutil.NullStringPtr(v.RequestID), Visibility: v.Visibility, TokenKind: int64(v.TokenKind), Policies: v.Policies, CreatorID: sqlutil.NullStringPtr(v.CreatorID), CreatorName: sqlutil.NullStringPtr(v.CreatorName), CreatorEmail: sqlutil.NullStringPtr(v.CreatorEmail)}
}

//nolint:unused // helper for potential reverse mapping, kept for symmetry
func fromIssued(v db.IssuedApiKey) dbpg.IssuedApiKey {
	return dbpg.IssuedApiKey{NID: v.NID, KeyID: v.KeyID, Name: v.Name, TokenPrefix: v.TokenPrefix, Version: int32(v.Version), ActorID: toNullStringPtr(v.ActorID), Scopes: v.Scopes, Status: v.Status, Metadata: v.Metadata, LastUsedAt: sqlutil.ToNullTime(v.LastUsedAt), ExpiresAt: sqlutil.ToNullTime(v.ExpiresAt), CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt, RateLimitQuota: sqlutil.ToNullInt64(v.RateLimitQuota), RateLimitWindow: sqlutil.ToNullInt64(v.RateLimitWindow), RevocationReason: v.RevocationReason, RevocationReasonText: toNullStringPtr(v.RevocationReasonText), AllowedCidrs: toNullRawMessage(v.AllowedCidrs), RequestID: toNullStringPtr(v.RequestID), Visibility: v.Visibility} //nolint:gosec // Version is bounded and safe for int32
}

//nolint:unused // helper for symmetry
func fromImported(v db.ImportedApiKey) dbpg.ImportedApiKey {
	return dbpg.ImportedApiKey{NID: v.NID, KeyID: v.KeyID, Name: v.Name, ActorID: toNullStringPtr(v.ActorID), Scopes: v.Scopes, Status: v.Status, Metadata: v.Metadata, LastUsedAt: sqlutil.ToNullTime(v.LastUsedAt), ExpiresAt: sqlutil.ToNullTime(v.ExpiresAt), CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt, RateLimitQuota: sqlutil.ToNullInt64(v.RateLimitQuota), RateLimitWindow: sqlutil.ToNullInt64(v.RateLimitWindow), RevocationReason: v.RevocationReason, RevocationReasonText: toNullStringPtr(v.RevocationReasonText), AllowedCidrs: toNullRawMessage(v.AllowedCidrs), RequestID: toNullStringPtr(v.RequestID), Visibility: v.Visibility}
}

//nolint:unused // helper kept for symmetry
func toNullStringPtr(v *string) sql.NullString {
	if v == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: *v, Valid: true}
}

func nullRawMessage(v pqtype.NullRawMessage) json.RawMessage {
	if !v.Valid {
		return nil
	}
	return v.RawMessage
}

func toNullRawMessage(v json.RawMessage) pqtype.NullRawMessage {
	return pqtype.NullRawMessage{RawMessage: v, Valid: v != nil}
}

func nullableStatus(v int32) sql.NullInt32 {
	if v == 0 {
		return sql.NullInt32{}
	}
	return sql.NullInt32{Int32: v, Valid: true}
}
func nullString(v string) sql.NullString { return sqlutil.ToNullString(v) }
