package laravel

import (
	"context"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	decisions "github.com/saidey/decisions-laravel-go"
	"go.laravel.com/event"
	"go.laravel.com/schedule"
)

func TestTaskEvents(t *testing.T) {
	c, f := setup(t, nil)
	d := event.New(TaskEvents(c))
	ctx := context.Background()
	good := schedule.Result{Task: schedule.TaskInfo{Name: "clean", Expression: "* * * * *"}, Duration: 2 * time.Millisecond}
	bad := schedule.Result{Task: schedule.TaskInfo{Name: "bad", Expression: "0 * * * *"}, Err: errors.New("synthetic failure")}
	_ = d.Dispatch(ctx, schedule.TaskFinished{Result: good})
	_ = d.Dispatch(ctx, schedule.TaskFinished{Result: bad})
	_ = d.Dispatch(ctx, schedule.TaskFailed{Result: bad})
	got := records(t, c, f)
	if len(got) != 3 {
		t.Fatalf("records: %v", got)
	}
	if got[0]["status"] != "ok" || got[0]["ms"] != float64(2) || got[1]["status"] != "failed" || got[2]["t"] != "exception" || got[1]["trace"] != got[2]["trace"] || got[0]["trace"] == got[1]["trace"] {
		t.Fatal(got)
	}
}

func TestConcurrentTaskTraces(t *testing.T) {
	c, f := setup(t, nil)
	d := event.New(TaskEvents(c))
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = d.Dispatch(context.Background(), schedule.TaskFinished{Result: schedule.Result{Task: schedule.TaskInfo{Name: fmt.Sprint(i)}}})
		}(i)
	}
	wg.Wait()
	got := records(t, c, f)
	seen := map[any]bool{}
	for _, r := range got {
		id := r["trace"]
		if id == nil || seen[id] {
			t.Fatalf("duplicate trace: %v", r)
		}
		seen[id] = true
	}
	if len(seen) != 40 {
		t.Fatal(len(seen))
	}
}

func TestScheduleInventory(t *testing.T) {
	c, f := setup(t, func(c *decisions.Config) { c.Deploy = "synthetic-deploy" })
	s := schedule.New(schedule.Config{})
	s.Call("cleanup", func(context.Context) error { return nil }).Hourly()
	dir := t.TempDir()
	ctx, _ := decisions.WithTrace(context.Background())
	ScheduleInventory(ctx, c, s, WithInventoryLockDir(dir))
	ScheduleInventory(ctx, c, s, WithInventoryLockDir(dir))
	got := records(t, c, f)
	if len(got) != 1 || got[0]["trace"] != nil {
		t.Fatal(got)
	}
	tasks := got[0]["tasks"].([]any)
	task := tasks[0].(map[string]any)
	if task["command"] != "cleanup" || task["cron"] != "0 * * * *" || task["timezone"] != "UTC" {
		t.Fatal(task)
	}
}

func TestWrapCommand(t *testing.T) {
	c, f := setup(t, func(c *decisions.Config) { c.IgnoreCommands = []string{"ignored"} })
	for _, code := range []int{0, 7} {
		if got := WrapCommand(c, "run", func(ctx context.Context) int {
			if decisions.TraceFrom(ctx) == "" {
				t.Error("missing trace")
			}
			return code
		})(context.Background()); got != code {
			t.Fatal(got)
		}
	}
	WrapCommand(c, "ignored", func(ctx context.Context) int { c.Record(ctx, map[string]any{"t": "log"}); return 1 })(context.Background())
	if len(f.Batches()) != 2 {
		t.Fatalf("flush batches: %d", len(f.Batches()))
	}
	got := records(t, c, f)
	if len(got) != 2 || got[0]["exit"] != float64(0) || got[1]["exit"] != float64(7) || got[0]["trace"] == got[1]["trace"] {
		t.Fatal(got)
	}
}

func TestRootHasNoLaravelImport(t *testing.T) {
	files, err := filepath.Glob("../*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			if strings.Contains(imp.Path.Value, "go.laravel.com") {
				t.Errorf("%s imports framework", path)
			}
		}
	}
	if len(files) == 0 {
		t.Fatal(os.ErrNotExist)
	}
}

func TestScheduleRunDispatchesOneCompletion(t *testing.T) {
	c, f := setup(t, nil)
	s := schedule.New(schedule.Config{Events: event.New(TaskEvents(c))})
	s.Call("success", func(context.Context) error { return nil })
	s.Call("failure", func(context.Context) error { return errors.New("synthetic failure") })
	due, err := s.Run(context.Background(), nil)
	if due != 2 || err == nil {
		t.Fatalf("due=%d err=%v", due, err)
	}
	got := records(t, c, f)
	counts := map[string]int{}
	for _, record := range got {
		counts[record["t"].(string)]++
	}
	if counts["task"] != 2 || counts["exception"] != 1 {
		t.Fatal(got)
	}
}

func TestInventoryScopesAndInactive(t *testing.T) {
	dir := t.TempDir()
	s := schedule.New(schedule.Config{})
	s.Call("cleanup", func(context.Context) error { return nil }).Hourly()
	for _, tc := range []struct{ token, environment string }{{"token-one", "test"}, {"token-two", "test"}, {"token-one", "staging"}} {
		c, f := setup(t, func(cfg *decisions.Config) { cfg.Token = tc.token; cfg.Environment = tc.environment })
		ScheduleInventory(context.Background(), c, s, WithInventoryLockDir(dir))
		if got := records(t, c, f); len(got) != 1 {
			t.Fatalf("%+v: got %v", tc, got)
		}
	}
	inactiveDir := t.TempDir()
	c, _ := setup(t, func(cfg *decisions.Config) { cfg.Enabled = false })
	ScheduleInventory(context.Background(), c, s, WithInventoryLockDir(inactiveDir))
	entries, err := os.ReadDir(inactiveDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("inactive files: %v, %v", entries, err)
	}
}
