package laravel

import (
	"context"
	"time"

	decisions "github.com/saidey/decisions-laravel-go"
	"go.laravel.com/cache"
)

type recordingStore struct {
	cache.Store
	client *decisions.Client
	name   string
}

// WrapCacheStore records successful cache operations on the underlying store.
func WrapCacheStore(c *decisions.Client, store cache.Store, name string) cache.Store {
	base := &recordingStore{Store: store, client: c, name: name}
	many, hasMany := store.(cache.ManyStore)
	pruning, hasPrune := store.(cache.PruningStore)
	if hasMany && hasPrune {
		return &recordingManyPruningStore{recordingManyStore: recordingManyStore{base, many}, pruning: pruning}
	}
	if hasMany {
		return &recordingManyStore{base, many}
	}
	if hasPrune {
		return &recordingPruningStore{base, pruning}
	}
	return base
}
func (s *recordingStore) record(ctx context.Context, op, key string, start time.Time) {
	decisions.RecordCache(ctx, s.client, op, key, s.name, float64(time.Since(start))/float64(time.Millisecond))
}

// Get reads a value and records a hit or miss.
func (s *recordingStore) Get(ctx context.Context, key string) ([]byte, error) {
	start := time.Now()
	value, err := s.Store.Get(ctx, key)
	if err == nil {
		op := "hit"
		if value == nil {
			op = "miss"
		}
		s.record(ctx, op, key, start)
	}
	return value, err
}

// Put writes a value and records successful writes.
func (s *recordingStore) Put(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	start := time.Now()
	err := s.Store.Put(ctx, key, value, ttl)
	if err == nil {
		s.record(ctx, "write", key, start)
	}
	return err
}

// CompareAndSwap records successful swaps.
func (s *recordingStore) CompareAndSwap(ctx context.Context, key string, old, value []byte, ttl time.Duration) (bool, error) {
	start := time.Now()
	ok, err := s.Store.CompareAndSwap(ctx, key, old, value, ttl)
	if err == nil && ok {
		s.record(ctx, "write", key, start)
	}
	return ok, err
}

// Increment records successful increments.
func (s *recordingStore) Increment(ctx context.Context, key string, by int64) (int64, bool, error) {
	start := time.Now()
	n, ok, err := s.Store.Increment(ctx, key, by)
	if err == nil && ok {
		s.record(ctx, "write", key, start)
	}
	return n, ok, err
}

// Forget records successful removals.
func (s *recordingStore) Forget(ctx context.Context, key string) error {
	start := time.Now()
	err := s.Store.Forget(ctx, key)
	if err == nil {
		s.record(ctx, "forget", key, start)
	}
	return err
}

// Optional store capabilities are preserved so wrapping does not change cache behavior.
type recordingManyStore struct {
	*recordingStore
	many cache.ManyStore
}

// GetMany records hits and misses for returned values.
func (s *recordingManyStore) GetMany(ctx context.Context, keys []string) ([][]byte, error) {
	start := time.Now()
	values, err := s.many.GetMany(ctx, keys)
	if err == nil {
		for i, key := range keys {
			if i >= len(values) {
				break
			}
			op := "hit"
			if values[i] == nil {
				op = "miss"
			}
			s.record(ctx, op, key, start)
		}
	}
	return values, err
}

// PutMany records successful writes.
func (s *recordingManyStore) PutMany(ctx context.Context, values map[string][]byte, ttl time.Duration) error {
	start := time.Now()
	err := s.many.PutMany(ctx, values, ttl)
	if err == nil {
		for key := range values {
			s.record(ctx, "write", key, start)
		}
	}
	return err
}

type recordingPruningStore struct {
	*recordingStore
	pruning cache.PruningStore
}

// Prune forwards pruning to the underlying store.
func (s *recordingPruningStore) Prune(ctx context.Context) error { return s.pruning.Prune(ctx) }

type recordingManyPruningStore struct {
	recordingManyStore
	pruning cache.PruningStore
}

// Prune forwards pruning to the underlying store.
func (s *recordingManyPruningStore) Prune(ctx context.Context) error { return s.pruning.Prune(ctx) }
