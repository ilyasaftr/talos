package service

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/ory/talos/internal/errdef"
	db "github.com/ory/talos/internal/persistence/sqlc/generated"
	"github.com/ory/talos/internal/persistence/sqlutil"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

// Default issued-token prefixes per kind.
const (
	DefaultUserPrefix    = "klawu_uat"
	DefaultAccountPrefix = "klawu_oat"
	DefaultGenericPrefix = "klawu_pat"
)

// ExpiringSoonWindow is how far ahead of expiry a key reports
// expiring_soon=true in inventory/verify responses.
const ExpiringSoonWindow = 14 * 24 * time.Hour

// DefaultTokenTTL is applied when a mint request omits ttl and no
// project default is configured. Never-expire is never a default.
const DefaultTokenTTL = 90 * 24 * time.Hour

type creatorInfo struct {
	ID    string
	Name  string
	Email string
}

// validateCanonicalScopes rejects legacy scope ids. Canonical ids are
// com.klawu.<resource>.<action>; the old com.klawu.api.* namespace and
// suffixed ids such as marketplace.invoke:<slug> are gone. A slug is
// a resource binding (service_ids/resource_kind on a policy), never
// part of the permission id.
func validateCanonicalScopes(scopes []string) error {
	for _, scope := range scopes {
		if strings.HasPrefix(scope, "com.klawu.api.") || strings.HasPrefix(scope, "marketplace.invoke:") || (strings.HasPrefix(scope, "com.klawu.") && strings.Contains(scope, ":")) {
			return errdef.BadRequest("legacy scope id " + scope + " is not accepted; use the canonical com.klawu.<resource>.<action> id and bind resources via policy service_ids/resource_kind")
		}
	}
	return nil
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// normalizePolicies validates and canonicalizes policy blocks.
// Ceiling policies may omit organization_ids: an unbound ceiling
// entry covers flat scopes only and never an org-bound pair.
func normalizePolicies(in []*talosv2alpha1.TokenPolicy) ([]*talosv2alpha1.TokenPolicy, error) {
	return normalizePoliciesMode(in, false)
}

func normalizeCeilingPolicies(in []*talosv2alpha1.TokenPolicy) ([]*talosv2alpha1.TokenPolicy, error) {
	return normalizePoliciesMode(in, true)
}

func normalizePoliciesMode(in []*talosv2alpha1.TokenPolicy, ceiling bool) ([]*talosv2alpha1.TokenPolicy, error) {
	out := make([]*talosv2alpha1.TokenPolicy, 0, len(in))
	for _, p := range in {
		if p == nil {
			continue
		}
		np := &talosv2alpha1.TokenPolicy{
			Permissions:     dedupeStrings(p.GetPermissions()),
			OrganizationIds: dedupeStrings(p.GetOrganizationIds()),
			ResourceKind:    strings.TrimSpace(p.GetResourceKind()),
			ServiceIds:      dedupeStrings(p.GetServiceIds()),
		}
		if err := validateCanonicalScopes(np.Permissions); err != nil {
			return nil, err
		}
		if len(np.Permissions) == 0 {
			return nil, errdef.BadRequest("policy permissions must not be empty")
		}
		if len(np.OrganizationIds) == 0 && !ceiling {
			return nil, errdef.BadRequest("policy organization_ids must not be empty: permissions are always bound to an organization")
		}
		out = append(out, np)
	}
	return out, nil
}

func unionPolicyScopes(policies []*talosv2alpha1.TokenPolicy) []string {
	all := make([]string, 0, len(policies))
	for _, p := range policies {
		all = append(all, p.Permissions...)
	}
	return dedupeStrings(all)
}

func sameStringSet(a, b []string) bool {
	if len(dedupeStrings(a)) != len(dedupeStrings(b)) {
		return false
	}
	for _, v := range dedupeStrings(a) {
		if !slices.Contains(b, v) {
			return false
		}
	}
	return true
}

// resolvePolicies merges the proto policies field and flat scopes
// into the authoritative policy set plus the flat scope union.
// Metadata carries no grant. When policies exist, scopes must be
// exactly their union: a mismatched union would reintroduce
// permission-for-org flattening ambiguity.
func resolvePolicies(reqPolicies []*talosv2alpha1.TokenPolicy, scopes []string) ([]*talosv2alpha1.TokenPolicy, []string, error) {
	policies, err := normalizePolicies(reqPolicies)
	if err != nil {
		return nil, nil, err
	}
	if err := validateCanonicalScopes(scopes); err != nil {
		return nil, nil, err
	}
	if len(policies) > 0 {
		union := unionPolicyScopes(policies)
		if len(scopes) > 0 && !sameStringSet(scopes, union) {
			return nil, nil, errdef.BadRequest("scopes must equal the union of policy permissions; enforce permission-for-organization pairs via policies")
		}
		return policies, union, nil
	}
	return policies, dedupeStrings(scopes), nil
}

// checkCeiling enforces the caller-supplied mint cap. A nil ceiling
// means the caller did not supply one (rotation requires one; see
// RotateIssuedApiKey). Coverage is per permission-for-organization
// pair, narrowed by resource_kind/service_ids when the ceiling
// specifies them.
func checkCeiling(policies []*talosv2alpha1.TokenPolicy, scopes []string, ceiling *talosv2alpha1.PermissionCeiling) error {
	if ceiling == nil {
		return nil
	}
	ceilingPolicies, err := normalizeCeilingPolicies(ceiling.GetPolicies())
	if err != nil {
		return err
	}
	if len(policies) == 0 {
		for _, scope := range scopes {
			covered := false
			for _, cp := range ceilingPolicies {
				if slices.Contains(cp.Permissions, scope) {
					covered = true
					break
				}
			}
			if !covered {
				return errdef.ErrForbidden().WithReasonf("permission %s exceeds the creator ceiling", scope)
			}
		}
		return nil
	}
	for _, p := range policies {
		for _, perm := range p.Permissions {
			for _, org := range p.OrganizationIds {
				if !ceilingCovers(ceilingPolicies, perm, org, p) {
					return errdef.ErrForbidden().WithReasonf("permission %s for organization %s exceeds the creator ceiling", perm, org)
				}
			}
		}
	}
	return nil
}

func ceilingCovers(ceiling []*talosv2alpha1.TokenPolicy, perm, org string, want *talosv2alpha1.TokenPolicy) bool {
	for _, cp := range ceiling {
		if !slices.Contains(cp.Permissions, perm) || !slices.Contains(cp.OrganizationIds, org) {
			continue
		}
		if cp.ResourceKind != "" && cp.ResourceKind != want.ResourceKind {
			continue
		}
		if len(cp.ServiceIds) > 0 {
			if len(want.ServiceIds) == 0 {
				continue // ceiling is service-narrowed, request is not
			}
			ok := true
			for _, sid := range want.ServiceIds {
				if !slices.Contains(cp.ServiceIds, sid) {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
		}
		return true
	}
	return false
}

type policyJSON struct {
	Permissions     []string `json:"permissions"`
	OrganizationIDs []string `json:"organization_ids"`
	ResourceKind    string   `json:"resource_kind,omitempty"`
	ServiceIDs      []string `json:"service_ids,omitempty"`
}

func policiesToJSON(policies []*talosv2alpha1.TokenPolicy) json.RawMessage {
	if len(policies) == 0 {
		return json.RawMessage(`[]`)
	}
	out := make([]policyJSON, 0, len(policies))
	for _, p := range policies {
		out = append(out, policyJSON{
			Permissions:     sqlutil.NonNilSlice(p.Permissions),
			OrganizationIDs: sqlutil.NonNilSlice(p.OrganizationIds),
			ResourceKind:    p.ResourceKind,
			ServiceIDs:      p.ServiceIds,
		})
	}
	b, err := json.Marshal(out)
	if err != nil {
		return json.RawMessage(`[]`)
	}
	return b
}

func policiesFromJSON(raw json.RawMessage) []*talosv2alpha1.TokenPolicy {
	if len(raw) == 0 {
		return nil
	}
	var in []policyJSON
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil
	}
	out := make([]*talosv2alpha1.TokenPolicy, 0, len(in))
	for _, p := range in {
		out = append(out, &talosv2alpha1.TokenPolicy{
			Permissions:     p.Permissions,
			OrganizationIds: p.OrganizationIDs,
			ResourceKind:    p.ResourceKind,
			ServiceIds:      p.ServiceIDs,
		})
	}
	return out
}

// keyPolicies returns the authoritative policies for a stored key:
// the first-class policies column only. Metadata carries no grant.
func keyPolicies(key db.IssuedApiKey) []*talosv2alpha1.TokenPolicy {
	return policiesFromJSON(key.Policies)
}

// filterPoliciesForScopes narrows policies to a derived token's
// requested scope subset, preserving permission-for-org pairing.
func filterPoliciesForScopes(policies []*talosv2alpha1.TokenPolicy, scopes []string) []*talosv2alpha1.TokenPolicy {
	out := make([]*talosv2alpha1.TokenPolicy, 0, len(policies))
	for _, p := range policies {
		var perms []string
		for _, perm := range p.Permissions {
			if slices.Contains(scopes, perm) {
				perms = append(perms, perm)
			}
		}
		if len(perms) == 0 {
			continue
		}
		out = append(out, &talosv2alpha1.TokenPolicy{
			Permissions:     perms,
			OrganizationIds: p.OrganizationIds,
			ResourceKind:    p.ResourceKind,
			ServiceIds:      p.ServiceIds,
		})
	}
	return out
}

func policyOrganizationIDs(policies []*talosv2alpha1.TokenPolicy) []string {
	all := make([]string, 0, len(policies))
	for _, p := range policies {
		all = append(all, p.OrganizationIds...)
	}
	return dedupeStrings(all)
}

// keyBoundToOrganization reports whether a key belongs in an
// organization's inventory: account tokens owned by the organization
// (actor_id org:<id>) and member user tokens whose policies bind it.
func keyBoundToOrganization(key db.IssuedApiKey, organizationID string) bool {
	if sqlutil.Deref(key.ActorID) == "org:"+organizationID {
		return true
	}
	return slices.Contains(policyOrganizationIDs(keyPolicies(key)), organizationID)
}

func expiringSoon(status int32, expiresAt *time.Time, now time.Time) bool {
	if status != int32(talosv2alpha1.KeyStatus_KEY_STATUS_ACTIVE) || expiresAt == nil {
		return false
	}
	return expiresAt.After(now) && !expiresAt.After(now.Add(ExpiringSoonWindow))
}

// resolveTokenKind picks the token kind from the explicit field,
// then the actor_id convention (user:/org:).
func resolveTokenKind(reqKind talosv2alpha1.TokenKind, actorID string) talosv2alpha1.TokenKind {
	if reqKind != talosv2alpha1.TokenKind_TOKEN_KIND_UNSPECIFIED {
		return reqKind
	}
	switch {
	case strings.HasPrefix(actorID, "user:"):
		return talosv2alpha1.TokenKind_TOKEN_KIND_USER
	case strings.HasPrefix(actorID, "org:"):
		return talosv2alpha1.TokenKind_TOKEN_KIND_ACCOUNT
	default:
		return talosv2alpha1.TokenKind_TOKEN_KIND_UNSPECIFIED
	}
}

func resolveCreator(id, name, email string) creatorInfo {
	return creatorInfo{ID: strings.TrimSpace(id), Name: strings.TrimSpace(name), Email: strings.TrimSpace(email)}
}

// tokenKindFromDB converts the stored kind, treating out-of-range
// values as unspecified.
func tokenKindFromDB(v int64) talosv2alpha1.TokenKind {
	switch v {
	case int64(talosv2alpha1.TokenKind_TOKEN_KIND_USER):
		return talosv2alpha1.TokenKind_TOKEN_KIND_USER
	case int64(talosv2alpha1.TokenKind_TOKEN_KIND_ACCOUNT):
		return talosv2alpha1.TokenKind_TOKEN_KIND_ACCOUNT
	default:
		return talosv2alpha1.TokenKind_TOKEN_KIND_UNSPECIFIED
	}
}

func tokenKindLabel(kind talosv2alpha1.TokenKind) string {
	switch kind {
	case talosv2alpha1.TokenKind_TOKEN_KIND_USER:
		return "user"
	case talosv2alpha1.TokenKind_TOKEN_KIND_ACCOUNT:
		return "account"
	case talosv2alpha1.TokenKind_TOKEN_KIND_UNSPECIFIED:
		return "generic"
	default:
		return "generic"
	}
}

// marshalScopes encodes the flat scope union; marshaling a string
// slice cannot fail, so the empty array is a safe fallback.
func marshalScopes(scopes []string) json.RawMessage {
	b, err := json.Marshal(sqlutil.NonNilSlice(scopes))
	if err != nil {
		return json.RawMessage(`[]`)
	}
	return b
}
