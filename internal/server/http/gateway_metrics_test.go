package http

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRouteTemplate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		path   string
		params map[string]string
		want   string
	}{
		{
			name: "literal route without parameters is returned as-is",
			path: "/v2alpha1/derivedKeys/jwks.json",
			want: "/v2alpha1/derivedKeys/jwks.json",
		},
		{
			name:   "single captured segment becomes a placeholder",
			path:   "/v2alpha1/admin/issuedApiKeys/key_abc123",
			params: map[string]string{"key_id": "key_abc123"},
			want:   "/v2alpha1/admin/issuedApiKeys/{key_id}",
		},
		{
			name:   "dotted parameter name is kept verbatim",
			path:   "/v2alpha1/admin/issuedApiKeys/key_abc123",
			params: map[string]string{"issued_api_key.key_id": "key_abc123"},
			want:   "/v2alpha1/admin/issuedApiKeys/{issued_api_key.key_id}",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, routeTemplate(tc.path, tc.params))
		})
	}
}
