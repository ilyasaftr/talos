package service

import (
	"context"
	"encoding/json"
	"testing"

	db "github.com/ory/talos/internal/persistence/sqlc/generated"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

// Metadata carries no grant: policies, creator, and kind come from
// first-class fields only.
func TestMetadataCarriesNoGrant(t *testing.T) {
	key := db.IssuedApiKey{
		Metadata: json.RawMessage(`{"policies":[{"permissions":["com.klawu.ticket.read"],"organization_ids":["org-a"]}],"kind":"account","creator_id":"mallory"}`),
	}
	if got := keyPolicies(key); len(got) != 0 {
		t.Fatalf("metadata policies must be ignored, got %v", got)
	}
	if got := resolveTokenKind(talosv2alpha1.TokenKind_TOKEN_KIND_UNSPECIFIED, "user:u1"); got != talosv2alpha1.TokenKind_TOKEN_KIND_USER {
		t.Fatalf("kind from actor convention, got %v", got)
	}
	if got := resolveCreator("", "", ""); got.ID != "" {
		t.Fatalf("creator must not come from metadata, got %+v", got)
	}
	policies, scopes, err := resolvePolicies(nil, []string{"com.klawu.ticket.read"})
	if err != nil || len(policies) != 0 || len(scopes) != 1 {
		t.Fatalf("flat scopes only: policies=%v scopes=%v err=%v", policies, scopes, err)
	}
}

func TestForwardedIPContext(t *testing.T) {
	ctx, err := forwardedIPContext(context.Background(), "203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	if ctx == context.Background() {
		t.Fatal("forwarded IP must be recorded")
	}
	if _, err := forwardedIPContext(context.Background(), "not-an-ip"); err == nil {
		t.Fatal("malformed client_ip must fail loud")
	}
	if _, err := forwardedIPContext(context.Background(), ""); err != nil {
		t.Fatalf("absent client_ip is fine: %v", err)
	}
}
