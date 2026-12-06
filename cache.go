package decisions

import (
	"context"
	"time"

	"github.com/saidey/decisions-laravel-go/redact"
)

// RecordCache records a cache hit, miss, write or forget without recording its value.
func RecordCache(ctx context.Context, c *Client, op, key, store string, ms float64) {
	// Session keys are never captured, even when ordinary keys are enabled.
	safeKey := redact.CacheKey(key, nil, true, redact.CacheOptions{Store: store})
	if safeKey != redact.Marker {
		safeKey = redact.CacheKey(key, []byte(c.cfg.AppKey), false, redact.CacheOptions{Store: store})
	}
	event := map[string]any{"t": "cache", "op": op, "key": safeKey, "store": store, "ms": ms}
	addTiming(event, ctx, time.Now().Add(-time.Duration(ms*float64(time.Millisecond))))
	c.Record(ctx, event)
}
