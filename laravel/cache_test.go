package laravel

import (
	"context"
	"testing"
	"time"

	"go.laravel.com/cache"
)

func TestCacheStore(t *testing.T) {
	c, f := setup(t, nil)
	s := WrapCacheStore(c, cache.NewMemoryStore(), "memory")
	ctx := context.Background()
	if _, err := s.Get(ctx, "item"); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "item", []byte("value"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "item"); err != nil {
		t.Fatal(err)
	}
	if err := s.Forget(ctx, "item"); err != nil {
		t.Fatal(err)
	}
	events := records(t, c, f)
	if len(events) != 4 {
		t.Fatal(events)
	}
	for i, op := range []string{"miss", "write", "hit", "forget"} {
		if events[i]["op"] != op {
			t.Fatal(events)
		}
	}
}
