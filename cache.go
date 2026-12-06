package decisions

import (
	"context"
	"time"
)

// RecordCache records a cache hit, miss, write or forget without recording its value.
func RecordCache(ctx context.Context, c *Client, op, key, store string, ms float64) {
	event := map[string]any{"t": "cache", "op": op, "key": key, "store": store, "ms": ms}
	addTiming(event, ctx, time.Now().Add(-time.Duration(ms*float64(time.Millisecond))))
	c.Record(ctx, event)
}
