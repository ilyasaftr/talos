package ratelimit

import (
	"context"

	"go.opentelemetry.io/otel/attribute"

	"github.com/ory/x/otelx"

	"github.com/ory/talos/internal/tracing"
	talosv2alpha1 "github.com/ory/talos/pkg/api/talos/v2alpha1"
)

// DecisionRecorder receives the outcome of each enforced rate-limit decision.
type DecisionRecorder interface {
	RecordRateLimitDecision(allowed bool)
}

// Observed decorates a Limiter with a span per check and a decision counter.
// Only enforced decisions are recorded: errors are traced but not counted.
type Observed struct {
	delegate Limiter
	recorder DecisionRecorder
}

// NewObserved wraps delegate so that every Allow call is traced and its outcome
// reported to recorder.
func NewObserved(delegate Limiter, recorder DecisionRecorder) *Observed {
	return &Observed{delegate: delegate, recorder: recorder}
}

// Allow delegates to the wrapped limiter inside a span named ratelimit.Allow.
func (o *Observed) Allow(ctx context.Context, keyID string, policy *talosv2alpha1.RateLimitPolicy) (result *Result, err error) {
	ctx, span := tracing.Start(ctx, "ratelimit.Allow", attribute.String("key_id", keyID))
	defer otelx.End(span, &err)

	result, err = o.delegate.Allow(ctx, keyID, policy)
	if err == nil {
		o.recorder.RecordRateLimitDecision(result.Allowed)
	}
	return result, err
}

// Enabled reports the wrapped limiter's enforcement mode.
func (o *Observed) Enabled() bool { return o.delegate.Enabled() }

// Close closes the wrapped limiter.
func (o *Observed) Close() error { return o.delegate.Close() }
