package validation

import (
	"fmt"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/ory/talos/internal/errdef"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

// CreateKeyRequest represents normalized/validated inputs for creating a key.
type CreateKeyRequest struct {
	Name      string
	ActorID   string
	Fields    NormalizedFields
	TTL       time.Duration
	ExpiresAt *time.Time
}

// TTLOptions carries the TTL policy for a mint/import/rotate request.
type TTLOptions struct {
	// Default applies when ttl is omitted; <=0 means the 90-day default.
	Default time.Duration
	// Max caps finite TTLs; <=0 means no cap.
	Max time.Duration
	// NeverAcknowledged is the explicit warned-choice flag required
	// for an explicit ttl of 0s.
	NeverAcknowledged bool
	// AllowNever is the admin/ceiling ceiling for never-expire.
	AllowNever bool
}

// DefaultTTL is the mint default when no project default is set: 90 days.
const DefaultTTL = 90 * 24 * time.Hour

// ValidateAndNormalizeIssueRequest validates and normalizes an IssueApiKeyRequest.
// Returns a CreateKeyRequest ready for service layer processing.
func ValidateAndNormalizeIssueRequest(
	req *talosv2alpha1.IssueApiKeyRequest,
	opts TTLOptions,
) (CreateKeyRequest, error) {
	// Normalize fields
	fields, err := NormalizeCreateFields(
		req.GetScopes(),
		req.GetMetadata(),
		req.GetRateLimitPolicy(),
		req.GetIpRestriction(),
	)
	if err != nil {
		return CreateKeyRequest{}, err
	}

	// IssueApiKey does not require name or actor_id because the service generates
	// the key secret automatically — these are optional labels. ImportApiKey
	// requires both because the caller registers an existing external credential
	// and must explicitly declare its identity.

	// Validate metadata size
	if err := ValidateMetadataSize(fields.Metadata); err != nil {
		return CreateKeyRequest{}, err
	}

	ttl, err := ResolveTTL(req.GetTtl(), opts)
	if err != nil {
		return CreateKeyRequest{}, err
	}

	// Calculate expiration — nil for never-expire (ttl == 0)
	var exp *time.Time
	if ttl != 0 {
		t := time.Now().UTC().Add(ttl)
		exp = &t
	}

	return CreateKeyRequest{
		Name:      req.Name,
		ActorID:   req.ActorId,
		Fields:    fields,
		TTL:       ttl,
		ExpiresAt: exp,
	}, nil
}

// ImportKeyRequest represents normalized/validated inputs for importing a key.
type ImportKeyRequest struct {
	RawKey    string
	Name      string
	ActorID   string
	Fields    NormalizedFields
	ExpiresAt *time.Time
}

// ValidateAndNormalizeImportRequest validates and normalizes an ImportApiKeyRequest.
// TTL semantics follow ValidateAndNormalizeIssueRequest.
func ValidateAndNormalizeImportRequest(
	req *talosv2alpha1.ImportApiKeyRequest,
	opts TTLOptions,
) (ImportKeyRequest, error) {
	// Validate required fields
	if req.GetRawKey() == "" {
		return ImportKeyRequest{}, errdef.BadRequest("raw_key is required")
	}
	if req.GetName() == "" {
		return ImportKeyRequest{}, errdef.BadRequest("name is required")
	}
	// actor_id emptiness is also enforced by the proto min_len: 1 constraint (buf.validate).
	// This Go check is defense-in-depth for callers that bypass proto validation.
	if req.GetActorId() == "" {
		return ImportKeyRequest{}, errdef.BadRequest("actor_id is required")
	}

	// Normalize fields
	fields, err := NormalizeCreateFields(
		req.GetScopes(),
		req.GetMetadata(),
		req.GetRateLimitPolicy(),
		req.GetIpRestriction(),
	)
	if err != nil {
		return ImportKeyRequest{}, err
	}

	// Validate metadata size
	if err := ValidateMetadataSize(fields.Metadata); err != nil {
		return ImportKeyRequest{}, err
	}

	ttl, err := ResolveTTL(req.GetTtl(), opts)
	if err != nil {
		return ImportKeyRequest{}, err
	}

	// Calculate expiration — nil for never-expire (ttl == 0)
	var exp *time.Time
	if ttl != 0 {
		t := time.Now().UTC().Add(ttl)
		exp = &t
	}

	return ImportKeyRequest{
		RawKey:    req.GetRawKey(),
		Name:      req.GetName(),
		ActorID:   req.GetActorId(),
		Fields:    fields,
		ExpiresAt: exp,
	}, nil
}

// ResolveTTL produces a concrete TTL from the proto request.
//
//   - Omitted ttl: the project default, or 90 days when unset. Never
//     a never-expire default.
//   - Explicit 0s: never-expire, only with NeverAcknowledged and only
//     when the admin/ceiling ceiling allows it. Returns 0.
//   - Finite ttl: at least 1s and at most Max when a cap is set.
func ResolveTTL(pbDuration *durationpb.Duration, opts TTLOptions) (time.Duration, error) {
	if pbDuration == nil {
		ttl := opts.Default
		if ttl <= 0 {
			ttl = DefaultTTL
		}
		if opts.Max > 0 && ttl > opts.Max {
			return 0, errdef.BadRequest(fmt.Sprintf("ttl %s exceeds the project maximum of %s", ttl, opts.Max))
		}
		return ttl, nil
	}
	ttl := pbDuration.AsDuration()
	if ttl == 0 {
		if !opts.NeverAcknowledged {
			return 0, errdef.BadRequest("never-expire requires never_expire_acknowledged=true: it is an explicit, warned choice, not a default")
		}
		if !opts.AllowNever {
			return 0, errdef.BadRequest("never-expire is not allowed by the configured ceiling")
		}
		return 0, nil
	}
	if ttl < time.Second {
		return 0, errdef.BadRequest("ttl must be at least 1s or 0s for never-expire")
	}
	if opts.Max > 0 && ttl > opts.Max {
		return 0, errdef.BadRequest(fmt.Sprintf("ttl %s exceeds the project maximum of %s", ttl, opts.Max))
	}
	return ttl, nil
}

// reviewed - @aeneasr - 2026-03-26
