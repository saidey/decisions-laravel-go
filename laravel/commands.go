package laravel

import (
	"context"
	"time"

	decisions "github.com/saidey/decisions-laravel-go"
)

// WrapCommand instruments an explicit command entrypoint. Framework built-in
// commands and other entrypoints that are not wrapped are not covered.
func WrapCommand(c *decisions.Client, name string, run func(context.Context) int) func(context.Context) int {
	return func(ctx context.Context) (exit int) {
		ctx, _ = decisions.WithTrace(ctx)
		ignored := c.IgnoreCommand(name)
		if ignored {
			ctx = decisions.WithIgnoredTrace(ctx)
		}
		start := time.Now()
		defer func() {
			if !ignored {
				c.Record(ctx, map[string]any{"t": "command", "name": name, "ms": float64(time.Since(start)) / float64(time.Millisecond), "exit": exit})
			}
			flushCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = c.Flush(flushCtx)
		}()
		return run(ctx)
	}
}
