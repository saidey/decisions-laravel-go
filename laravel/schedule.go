package laravel

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	decisions "github.com/saidey/decisions-laravel-go"
	"github.com/saidey/decisions-laravel-go/redact"
	"go.laravel.com/event"
	"go.laravel.com/schedule"
)

// TaskEvents returns listeners for schedule.Config.Events. Failed runs emit
// both framework events; only TaskFailed records them. Admission failures have
// no TaskFinished and are recorded by TaskFailed too.
func TaskEvents(c *decisions.Client) []event.Listener {
	record := func(ctx context.Context, result schedule.Result, status string) {
		ctx, _ = decisions.WithTrace(ctx)
		c.Record(ctx, map[string]any{"t": "task", "ms": float64(result.Duration) / float64(time.Millisecond), "command": taskName(result.Task), "cron": result.Task.Expression, "status": status})
		if status == "failed" {
			c.CaptureError(ctx, result.Err)
		}
	}
	return []event.Listener{
		event.ListenAtDispatch(func(ctx context.Context, e schedule.TaskFinished) error {
			if e.Result.Err == nil {
				record(ctx, e.Result, "ok")
			}
			return nil
		}),
		event.ListenAtDispatch(func(ctx context.Context, e schedule.TaskFailed) error { record(ctx, e.Result, "failed"); return nil }),
	}
}

func taskName(t schedule.TaskInfo) string { return (redact.Scrub{}).Scrub(t.Name) }

var inventoryMu sync.Mutex

// InventoryOption configures schedule inventory reporting.
type InventoryOption func(*inventoryOptions)
type inventoryOptions struct{ dir string }

// WithInventoryLockDir overrides the temporary directory used for inventory locks.
func WithInventoryLockDir(dir string) InventoryOption {
	return func(o *inventoryOptions) { o.dir = dir }
}

// ScheduleInventory records the UTC five-field schedule at most hourly per deploy.
// A sampled-out inventory may suppress the next hour.
// Sub-minute Repeat intervals are not expressible in the inventory cron field;
// the framework's five-field expression is reported unchanged.
func ScheduleInventory(ctx context.Context, c *decisions.Client, s *schedule.Schedule, options ...InventoryOption) {
	if !c.Active() {
		return
	}
	o := inventoryOptions{dir: os.TempDir()}
	for _, option := range options {
		option(&o)
	}
	inventoryMu.Lock()
	defer inventoryMu.Unlock()
	path := filepath.Join(o.dir, "decisions-schedule-"+c.InventoryScope())
	// Serialize stale stamp replacement across processes as well as goroutines.
	guard, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return
	}
	defer guard.Close()
	if syscall.Flock(int(guard.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return
	}
	defer syscall.Flock(int(guard.Fd()), syscall.LOCK_UN)
	if info, err := os.Stat(path); err == nil {
		if time.Since(info.ModTime()) < time.Hour {
			return
		}
		if os.Remove(path) != nil {
			return
		}
	} else if !os.IsNotExist(err) {
		return
	}
	stamp, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return
	}
	if stamp.Close() != nil {
		_ = os.Remove(path)
		return
	}
	tasks := make([]map[string]any, 0)
	for _, t := range s.Tasks() {
		tasks = append(tasks, map[string]any{"command": taskName(t), "cron": t.Expression, "timezone": "UTC"})
	}
	c.Record(ctx, map[string]any{"t": "schedule", "tasks": tasks})
}
