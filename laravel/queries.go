package laravel

import (
	"context"
	"runtime"
	"strings"
	"time"

	decisions "github.com/saidey/decisions-laravel-go"
	"go.laravel.com/db"
)

// QueryListener records successful queries and invokes next when present. The
// framework does not expose bindings or failed queries to this listener. The
// client does not expose trace start or phase ID, so offsets are unavailable.
func QueryListener(c *decisions.Client, next db.Listener) db.Listener {
	return func(ctx context.Context, q db.ExecutedQuery) {
		var file any
		var line any
		var pcs [32]uintptr
		n := runtime.Callers(2, pcs[:])
		frames := runtime.CallersFrames(pcs[:n])
		for {
			frame, more := frames.Next()
			if frame.File != "" && !strings.HasPrefix(frame.Function, "go.laravel.com/") && !strings.HasPrefix(frame.Function, "github.com/saidey/decisions-laravel-go/") && !strings.HasPrefix(frame.Function, "runtime.") && !strings.HasPrefix(frame.Function, "testing.") {
				file, line = frame.File, frame.Line
				break
			}
			if !more {
				break
			}
		}
		c.Record(ctx, map[string]any{"t": "query", "ms": float64(q.Duration) / float64(time.Millisecond), "sql": q.SQL, "connection": q.Connection, "connection_type": q.Dialect.String(), "file": file, "line": line})
		if next != nil {
			next(ctx, q)
		}
	}
}
