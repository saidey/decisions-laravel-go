package decisions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saidey/decisions-laravel-go/transport"
	"github.com/saidey/decisions-laravel-go/wire"
)

func testConfig() Config {
	return Config{Enabled: true, Token: "synthetic", URL: "http://localhost", BufferSize: 5000, FlushInterval: time.Hour, Timeout: time.Second}
}
func TestConcurrentTraces(t *testing.T) {
	f := transport.NewFake()
	c, err := New(testConfig(), WithTransport(f))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, id := WithTrace(context.Background())
			for j := 0; j < 20; j++ {
				c.Record(ctx, map[string]any{"t": "query", "id": id})
			}
		}()
	}
	wg.Wait()
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, b := range f.Batches() {
		for _, r := range b.Records {
			var v map[string]any
			if json.Unmarshal(r, &v) != nil || v["trace"] != v["id"] {
				t.Fatal("trace mismatch")
			}
			n++
		}
	}
	if n != 1000 {
		t.Fatalf("records %d", n)
	}
}
func TestLossAndClose(t *testing.T) {
	f := transport.NewFake(transport.FakeResponse{Result: wire.Result{Dropped: 2}}, transport.FakeResponse{Err: errors.New("sensitive error")})
	cfg := testConfig()
	c, _ := New(cfg, WithTransport(f))
	c.Record(context.Background(), map[string]any{"t": "query"})
	if err := c.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Record(context.Background(), map[string]any{"t": "query"})
	err := c.Flush(context.Background())
	if err == nil || strings.Contains(err.Error(), "sensitive") {
		t.Fatal(err)
	}
	if c.Dropped() != 3 {
		t.Fatal(c.Dropped())
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Record(context.Background(), map[string]any{"t": "query"})
	if c.Dropped() != 4 {
		t.Fatal(c.Dropped())
	}
}
func TestSamplingAndIgnore(t *testing.T) {
	cfg := testConfig()
	cfg.Sample = map[string]float64{"zero": 0, "one": 1, "half": 0.5}
	cfg.IgnorePaths = []string{"/health*"}
	f := transport.NewFake()
	c, _ := New(cfg, WithTransport(f), WithRandSource(rand.NewSource(42)))
	ctx := context.Background()
	for i := 0; i < 1000; i++ {
		for _, typ := range []string{"zero", "one", "half"} {
			c.Record(ctx, map[string]any{"t": typ})
		}
	}
	if !c.IgnorePath("/health/live") {
		t.Fatal("path")
	}
	c.Record(c.WithPath(ctx, "/health/live"), map[string]any{"t": "one"})
	c.Close(ctx)
	counts := map[string]int{}
	for _, b := range f.Batches() {
		for _, r := range b.Records {
			var v struct {
				T string `json:"t"`
			}
			json.Unmarshal(r, &v)
			counts[v.T]++
		}
	}
	if counts["zero"] != 0 || counts["one"] != 1000 || counts["half"] < 400 || counts["half"] > 600 {
		t.Fatal(counts)
	}
}
func TestBatchBytes(t *testing.T) {
	f := transport.NewFake()
	c, _ := New(testConfig(), WithTransport(f))
	for i := 0; i < 200; i++ {
		c.Record(context.Background(), map[string]any{"t": "query", "data": strings.Repeat("x", 30000)})
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, b := range f.Batches() {
		raw, err := json.Marshal(b)
		if err != nil || len(raw) > wire.MaxBatchBytes || len(b.Records) > wire.MaxRecords {
			t.Fatal("bad batch")
		}
		n += len(b.Records)
	}
	if n != 200 || len(f.Batches()) < 2 {
		t.Fatalf("%d records %d batches", n, len(f.Batches()))
	}
}
func TestDisabledAndPhases(t *testing.T) {
	cfg := testConfig()
	cfg.Enabled = false
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Record(context.Background(), nil)
	if c.Dropped() != 0 || c.Close(context.Background()) != nil {
		t.Fatal("disabled")
	}
	ctx, _ := WithTrace(context.Background())
	ctx, end := WithPhase(ctx, "work")
	end()
	end()
	if len(PhasesFrom(ctx)) != 1 {
		t.Fatal("phase")
	}
}
func TestIgnoreError(t *testing.T) {
	sentinel := errors.New("ignored")
	cfg := testConfig()
	f := transport.NewFake()
	c, _ := New(cfg, WithTransport(f), WithIgnoredErrors(sentinel))
	c.CaptureError(context.Background(), fmt.Errorf("wrapped: %w", sentinel))
	c.Close(context.Background())
	if len(f.Batches()) != 0 {
		t.Fatal("ignored error recorded")
	}
}

func TestFullBufferDoesNotBlock(t *testing.T) {
	cfg := testConfig()
	cfg.BufferSize = 1
	f := transport.NewFake()
	c, _ := New(cfg, WithTransport(f))
	<-c.gate
	c.Record(context.Background(), map[string]any{"t": "query"})
	done := make(chan struct{})
	go func() { c.Record(context.Background(), map[string]any{"t": "query"}); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("record blocked")
	}
	if c.Dropped() != 1 {
		t.Fatal(c.Dropped())
	}
	c.gate <- struct{}{}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRecordCountBoundary(t *testing.T) {
	f := transport.NewFake()
	c, _ := New(testConfig(), WithTransport(f))
	<-c.gate
	for i := 0; i < 5000; i++ {
		c.Record(context.Background(), map[string]any{"t": "query"})
	}
	c.gate <- struct{}{}
	if err := c.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	c.Record(context.Background(), map[string]any{"t": "query"})
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, b := range f.Batches() {
		if len(b.Records) > wire.MaxRecords {
			t.Fatal("record limit")
		}
		count += len(b.Records)
	}
	if count != 5001 {
		t.Fatal(count)
	}
}
