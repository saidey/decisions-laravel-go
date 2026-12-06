package decisions

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/saidey/decisions-laravel-go/redact"
	"github.com/saidey/decisions-laravel-go/transport"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestHTTPAndCacheCapture(t *testing.T) {
	f := transport.NewFake()
	cfg := testConfig()
	cfg.AppKey = "synthetic"
	cfg.Capture.CacheKeys = true
	c, err := New(cfg, WithTransport(f))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) }))
	defer server.Close()
	ctx, _ := WithTrace(context.Background())
	ctx, end := WithPhase(ctx, "work")
	defer end()
	rt := NewTransport(c, http.DefaultTransport)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, "GET", server.URL+"/items?q=private", nil)
			req.Header.Set("X-Test", "private")
			resp, e := rt.RoundTrip(req)
			if e != nil {
				t.Error(e)
				return
			}
			resp.Body.Close()
		}()
	}
	wg.Wait()
	failure := errors.New("failure")
	bad := NewTransport(c, roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, failure }))
	req, _ := http.NewRequestWithContext(ctx, "GET", server.URL+"/error", nil)
	if _, err = bad.RoundTrip(req); err != failure {
		t.Fatal(err)
	}
	skip := NewTransport(c, roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, failure }))
	req, _ = http.NewRequest("GET", "http://localhost/ingest", nil)
	_, _ = skip.RoundTrip(req)
	for _, op := range []string{"hit", "miss", "write"} {
		RecordCache(ctx, c, op, "session:private", "memory", 1)
	}
	RecordCache(ctx, c, "write", "orders:42", "memory", 1)
	if err = c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	for _, b := range f.Batches() {
		for _, raw := range b.Records {
			var e map[string]any
			if err = json.Unmarshal(raw, &e); err != nil {
				t.Fatal(err)
			}
			events = append(events, e)
		}
	}
	if len(events) != 25 {
		t.Fatalf("events: %d", len(events))
	}
	var httpCount, failCount, sessionCount, normalCount int
	for _, e := range events {
		if e["t"] == "http" {
			httpCount++
			if strings.Contains(e["url"].(string), "private") || e["headers"] != nil || e["body"] != nil || e["phase_id"] == nil || e["offset_ms"] == nil {
				t.Fatal(e)
			}
			if e["status"] == float64(0) {
				failCount++
			}
		} else {
			if e["key"] == redact.Marker {
				sessionCount++
			} else if e["key"] == redact.CacheKey("orders:42", []byte(cfg.AppKey), false) {
				normalCount++
			} else {
				t.Fatal(e)
			}
		}
	}
	if httpCount != 21 || failCount != 1 || sessionCount != 3 || normalCount != 1 {
		t.Fatal(httpCount, failCount, sessionCount, normalCount)
	}
}
