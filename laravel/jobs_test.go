package laravel

import (
	"context"
	"go.laravel.com/queue"
	"testing"
)

func TestJobOutcomeStatuses(t *testing.T) {
	c, f := setup(t, nil)
	for _, outcome := range []queue.Outcome{queue.Succeeded, queue.Released, queue.Retrying, queue.Failed} {
		JobEvents(c)(context.Background(), queue.JobProcessed{Job: queue.JobInfo{Name: "synthetic"}, Outcome: outcome})
	}
	got := records(t, c, f)
	for i, want := range []string{"processed", "released", "released", "failed"} {
		if got[i]["status"] != want {
			t.Fatal(got)
		}
	}
}
