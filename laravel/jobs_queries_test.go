package laravel

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	decisions "github.com/saidey/decisions-laravel-go"
	"go.laravel.com/db"
	"go.laravel.com/queue"
	"go.laravel.com/web"
)

func TestQueryListener(t *testing.T) {
	c, f := setup(t, nil)
	ctx, id := decisions.WithTrace(context.Background())
	calls := 0
	listener := QueryListener(c, func(got context.Context, q db.ExecutedQuery) {
		calls++
		if decisions.TraceFrom(got) != id || q.SQL != "select ?" {
			t.Error("chain lost query context")
		}
	})
	listener(ctx, db.ExecutedQuery{SQL: "select ?", Duration: 2500 * time.Microsecond, Connection: "main", Dialect: db.Postgres})
	events := records(t, c, f)
	if calls != 1 || len(events) != 1 {
		t.Fatal(calls, events)
	}
	e := events[0]
	if e["t"] != "query" || e["sql"] != "select ?" || e["ms"] != 2.5 || e["connection"] != "main" || e["connection_type"] != "postgres" || e["trace"] != id {
		t.Fatal(e)
	}
	if _, ok := e["bindings"]; ok {
		t.Fatal(e)
	}
}

type memoryDriver struct {
	mu      sync.Mutex
	pending []*memoryJob
}
type memoryJob struct {
	payload []byte
	name    string
}

func (d *memoryDriver) Push(_ context.Context, name string, p []byte, _ time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending = append(d.pending, &memoryJob{payload: p, name: name})
	return nil
}
func (d *memoryDriver) Reserve(_ context.Context, _ []string) (queue.Reserved, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.pending) == 0 {
		return nil, nil
	}
	j := d.pending[0]
	d.pending = d.pending[1:]
	return j, nil
}
func (*memoryDriver) Clear(context.Context, string) (int64, error)      { return 0, nil }
func (j *memoryJob) Queue() string                                      { return j.name }
func (j *memoryJob) Payload() []byte                                    { return j.payload }
func (*memoryJob) Attempts() int                                        { return 1 }
func (*memoryJob) Renew(context.Context) (bool, error)                  { return true, nil }
func (*memoryJob) Delete(context.Context) (bool, error)                 { return true, nil }
func (*memoryJob) Release(context.Context, time.Duration) (bool, error) { return true, nil }

var jobClient *decisions.Client

type testJob struct{ Fail bool }

func (j testJob) Handle(ctx context.Context) error {
	jobClient.Record(ctx, map[string]any{"t": "log", "trace_copy": decisions.TraceFrom(ctx)})
	if j.Fail {
		return errors.New("synthetic failure")
	}
	return nil
}
func (testJob) Middleware() []queue.Middleware { return []queue.Middleware{JobMiddleware(jobClient)} }

type ignoredJob struct{}

func (ignoredJob) Handle(ctx context.Context) error {
	jobClient.Record(ctx, map[string]any{"t": "log"})
	return nil
}
func (ignoredJob) Middleware() []queue.Middleware {
	return []queue.Middleware{JobMiddleware(jobClient)}
}
func (ignoredJob) JobName() string { return "ignored" }

func TestWorkerJobsAndTraceIsolation(t *testing.T) {
	c, f := setup(t, func(cfg *decisions.Config) { cfg.IgnoreJobs = []string{"ignored"} })
	jobClient = c
	driver := &memoryDriver{}
	q, err := queue.New(queue.Config{Default: "memory", Connections: map[string]queue.Connection{"memory": {Driver: driver, Queue: "work"}}, Jobs: []any{testJob{}, ignoredJob{}}, Events: JobEvents(c)})
	if err != nil {
		t.Fatal(err)
	}
	w, err := q.Worker("memory")
	if err != nil {
		t.Fatal(err)
	}
	const count = 20
	for i := 0; i < count; i++ {
		if _, err = q.Dispatch(context.Background(), testJob{Fail: i == 0}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = q.Dispatch(context.Background(), ignoredJob{}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < count+1; i++ {
		job, err := w.Reserve(context.Background(), []string{"work"})
		if err != nil || job == nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := ProcessJob(context.Background(), w, job); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	seen := map[string]map[string]int{}
	for _, e := range records(t, c, f) {
		id, ok := e["trace"].(string)
		if !ok || id == "" {
			t.Fatal(e)
		}
		if seen[id] == nil {
			seen[id] = map[string]int{}
		}
		typ := e["t"].(string)
		if typ == "job" {
			if e["class"] == "" || e["queue"] != "work" || e["attempt"] != float64(1) || (e["status"] != "processed" && e["status"] != "failed") {
				t.Fatal(e)
			}
		}
		seen[id][typ]++
		if typ == "log" && e["trace_copy"] != id {
			t.Fatal(e)
		}
	}
	if len(seen) != count {
		t.Fatal(len(seen), seen)
	}
	failures := 0
	for _, types := range seen {
		if types["job"] != 1 || types["log"] != 1 {
			t.Fatal(types)
		}
		failures += types["exception"]
	}
	if failures != 1 {
		t.Fatal(failures)
	}
}

func TestQueryTimingInRequest(t *testing.T) {
	c, f := setup(t, nil)
	listener := QueryListener(c, nil)
	h := web.Handler(func(r *web.Request) *web.Response {
		ctx, end := decisions.WithPhase(r.Context(), "query")
		defer end()
		listener(ctx, db.ExecutedQuery{SQL: "select 1"})
		return &web.Response{Status: 200}
	}).Through(Middleware(c))
	h.Respond(web.NewRequest(httptest.NewRequest("GET", "/", nil)))
	listener(context.Background(), db.ExecutedQuery{SQL: "select 2"})
	var traced, plain bool
	for _, e := range records(t, c, f) {
		if e["t"] != "query" {
			continue
		}
		if e["sql"] == "select 1" {
			_, a := e["offset_ms"]
			_, b := e["phase_id"]
			traced = a && b
		} else {
			_, a := e["offset_ms"]
			_, b := e["phase_id"]
			plain = !a && !b
		}
	}
	if !traced || !plain {
		t.Fatal(traced, plain)
	}
}
