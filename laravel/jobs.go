package laravel

import (
	"context"
	"time"

	decisions "github.com/saidey/decisions-laravel-go"
	"go.laravel.com/queue"
)

type jobTraceKey struct{}

// JobMiddleware starts an isolated trace for a job. Attach it to each job's
// Middleware method. Worker events use the worker context, not this context;
// use ProcessJob to include both execution and events in the same trace.
func JobMiddleware(c *decisions.Client) queue.Middleware {
	return func(ctx context.Context, next func(context.Context) error) error {
		name := queue.AttemptOf(ctx).Name()
		if ctx.Value(jobTraceKey{}) != true {
			ctx, _ = decisions.WithTrace(ctx)
		}
		if c.IgnoreJob(name) {
			ctx = decisions.WithIgnoredTrace(ctx)
		}
		return next(ctx)
	}
}

// ProcessJob wraps a worker attempt in a fresh trace. It also covers attempts
// which never reach job middleware. Install JobEvents on the queue config.
func ProcessJob(ctx context.Context, worker *queue.Worker, job queue.Reserved) (queue.Processed, error) {
	ctx, _ = decisions.WithTrace(ctx)
	ctx = context.WithValue(ctx, jobTraceKey{}, true)
	return worker.Process(ctx, job)
}

// JobEvents records worker outcomes and permanent failures. It receives no
// dispatch events; applications can instrument dispatch explicitly if needed.
func JobEvents(c *decisions.Client) func(context.Context, any) {
	return func(ctx context.Context, event any) {
		switch e := event.(type) {
		case queue.JobProcessed:
			if c.IgnoreJob(e.Job.Name) {
				return
			}
			status := e.Outcome.String()
			switch e.Outcome {
			case queue.Succeeded:
				status = "processed"
			case queue.Retrying:
				status = "released"
			}
			c.Record(ctx, map[string]any{"t": "job", "ms": float64(e.Duration) / float64(time.Millisecond), "class": e.Job.Name, "queue": e.Job.Queue, "attempt": e.Job.Attempt, "status": status})
		case queue.JobFailed:
			if !c.IgnoreJob(e.Job.Name) {
				c.CaptureError(ctx, e.Err)
			}
		}
	}
}
