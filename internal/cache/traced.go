package cache

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/ory/x/otelx"

	"github.com/ory/talos/internal/tracing"
)

// Traced decorates a Cache with a span per operation. Spans record the lookup
// outcome only; cached values and their keys never leave the process as attributes.
type Traced[T any] struct {
	delegate Cache[T]
}

// NewTraced wraps delegate so that every cache operation is traced.
func NewTraced[T any](delegate Cache[T]) *Traced[T] {
	return &Traced[T]{delegate: delegate}
}

// Get delegates to the wrapped cache inside a span named cache.Get.
func (c *Traced[T]) Get(ctx context.Context, key string) (value T, ok bool, err error) {
	ctx, span := tracing.Start(ctx, "cache.Get")
	defer otelx.End(span, &err)

	value, ok, err = c.delegate.Get(ctx, key)
	span.SetAttributes(attribute.Bool("cache.hit", ok))
	return value, ok, err
}

// Set delegates to the wrapped cache inside a span named cache.Set.
func (c *Traced[T]) Set(ctx context.Context, key string, value T, ttl time.Duration) (err error) {
	ctx, span := tracing.Start(ctx, "cache.Set")
	defer otelx.End(span, &err)

	return c.delegate.Set(ctx, key, value, ttl)
}

// Delete delegates to the wrapped cache inside a span named cache.Delete.
func (c *Traced[T]) Delete(ctx context.Context, key string) (err error) {
	ctx, span := tracing.Start(ctx, "cache.Delete")
	defer otelx.End(span, &err)

	return c.delegate.Delete(ctx, key)
}

// Close closes the wrapped cache.
func (c *Traced[T]) Close() error { return c.delegate.Close() }

// Metrics returns the wrapped cache's statistics.
func (c *Traced[T]) Metrics() Metrics { return c.delegate.Metrics() }

// Wait blocks until the wrapped cache's pending writes are visible.
func (c *Traced[T]) Wait() { c.delegate.Wait() }
