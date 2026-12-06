package decisions

import (
	"context"
	"github.com/saidey/decisions-laravel-go/wire"
	"sync"
	"time"
)

type contextKey int

const (
	traceKey contextKey = iota
	ignoreKey
	phaseKey
	userKey
	clientKey
	traceFailureKey
)

type traceState struct {
	id     string
	start  time.Time
	mu     sync.Mutex
	phases []wire.Phase
}

var newTraceID = wire.NewTraceID

// WithTrace starts an isolated trace.
func WithTrace(ctx context.Context) (context.Context, string) {
	id, err := newTraceID()
	if err != nil {
		return context.WithValue(ctx, traceFailureKey, true), ""
	}
	s := &traceState{id: id, start: time.Now()}
	return context.WithValue(ctx, traceKey, s), s.id
}

// TraceFrom returns the trace ID in ctx.
func TraceFrom(ctx context.Context) string {
	if s, ok := ctx.Value(traceKey).(*traceState); ok {
		return s.id
	}
	return ""
}

// WithIgnoredTrace suppresses all records made with the returned context.
func WithIgnoredTrace(ctx context.Context) context.Context {
	return context.WithValue(ctx, ignoreKey, true)
}
func ignoredTrace(ctx context.Context) bool {
	ignored, _ := ctx.Value(ignoreKey).(bool)
	return ignored
}

// WithPhase starts a phase; the end function records it once.
func WithPhase(ctx context.Context, name string) (context.Context, func()) {
	s, _ := ctx.Value(traceKey).(*traceState)
	start := time.Now()
	id, err := newTraceID()
	if err != nil {
		return context.WithValue(ctx, traceFailureKey, true), func() {}
	}
	var once sync.Once
	end := func() {
		once.Do(func() {
			if s == nil {
				return
			}
			phase := wire.Phase{ID: id, Name: name, OffsetMS: float64(start.Sub(s.start)) / float64(time.Millisecond), DurationMS: float64(time.Since(start)) / float64(time.Millisecond)}
			s.mu.Lock()
			s.phases = append(s.phases, phase)
			s.mu.Unlock()
		})
	}
	return context.WithValue(ctx, phaseKey, id), end
}

// PhasesFrom returns a snapshot of completed phases.
func PhasesFrom(ctx context.Context) []wire.Phase {
	s, _ := ctx.Value(traceKey).(*traceState)
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]wire.Phase(nil), s.phases...)
}

// WithPath marks a context ignored when its path matches the client's rules.
func (c *Client) WithPath(ctx context.Context, path string) context.Context {
	if c.IgnorePath(path) {
		return WithIgnoredTrace(ctx)
	}
	return ctx
}

// WithUser associates an identity with captures made using ctx.
func WithUser(ctx context.Context, id, name, email string) context.Context {
	return context.WithValue(ctx, userKey, userIdentity{id, name, email})
}

type userIdentity struct{ id, name, email string }

func withClientContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, clientKey, true)
}
