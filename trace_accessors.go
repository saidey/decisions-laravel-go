package decisions

import (
	"context"
	"time"
)

// TraceStartFrom returns the start time of the trace in ctx, if present.
func TraceStartFrom(ctx context.Context) (time.Time, bool) {
	s, ok := ctx.Value(traceKey).(*traceState)
	if !ok || s == nil {
		return time.Time{}, false
	}
	return s.start, true
}

// PhaseIDFrom returns the phase ID in ctx, if present.
func PhaseIDFrom(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(phaseKey).(string)
	return id, ok && id != ""
}

func addTiming(event map[string]any, ctx context.Context, start time.Time) {
	if traceStart, ok := TraceStartFrom(ctx); ok {
		event["offset_ms"] = float64(start.Sub(traceStart)) / float64(time.Millisecond)
	}
	if phase, ok := PhaseIDFrom(ctx); ok {
		event["phase_id"] = phase
	}
}
