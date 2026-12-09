package http

import (
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"

	"github.com/ory/talos/internal/metrics"
)

// gatewayRouteMiddleware records the matched gRPC-Gateway route template so that
// HTTP metrics are labelled by route rather than by raw request path.
func gatewayRouteMiddleware(next runtime.HandlerFunc) runtime.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request, pathParams map[string]string) {
		metrics.SetRoute(r.Context(), routeTemplate(r.URL.Path, pathParams))
		next(w, r, pathParams)
	}
}

// routeTemplate rebuilds the route template of a matched path by replacing each
// captured path segment with its {name} placeholder. Only segments that were
// captured are rewritten, so the label set is bounded by the route table and
// client-supplied values never reach a metric label.
func routeTemplate(path string, pathParams map[string]string) string {
	if len(pathParams) == 0 {
		return path
	}
	names := slices.Sorted(maps.Keys(pathParams))
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		for _, name := range names {
			if segment == pathParams[name] {
				segments[i] = "{" + name + "}"
				break
			}
		}
	}
	return strings.Join(segments, "/")
}
