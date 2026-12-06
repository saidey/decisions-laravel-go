package decisions

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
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
			if e["key"] == redact.CacheKey("session:private", []byte(cfg.AppKey), true) {
				sessionCount++
			} else if e["key"] == "orders:42" {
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

func TestCacheAndHTTPPrivacyPipeline(t *testing.T) {
	for _, capture := range []bool{false, true} {
		t.Run(map[bool]string{false: "capture off", true: "capture on"}[capture], func(t *testing.T) {
			f := transport.NewFake()
			cfg := testConfig()
			cfg.AppKey = "synthetic"
			cfg.Capture.CacheKeys = capture
			cfg.Capture.SessionPrefixes = []string{"custom-session:"}
			c, err := New(cfg, WithTransport(f))
			if err != nil {
				t.Fatal(err)
			}
			RecordCache(context.Background(), c, "hit", "ordinary", "memory", 1)
			RecordCache(context.Background(), c, "hit", "custom-session:item", "memory", 1)
			rt := NewTransport(c, roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
			}))
			req, err := http.NewRequest("GET", "http://127.0.0.1/items?q=value&other=two", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = rt.RoundTrip(req); err != nil {
				t.Fatal(err)
			}
			if err = c.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			var events []map[string]any
			for _, b := range f.Batches() {
				for _, raw := range b.Records {
					var event map[string]any
					if err := json.Unmarshal(raw, &event); err != nil {
						t.Fatal(err)
					}
					events = append(events, event)
				}
			}
			if len(events) != 3 {
				t.Fatalf("got %d events", len(events))
			}
			want := redact.CacheKey("ordinary", []byte(cfg.AppKey), capture)
			if events[0]["key"] != want || events[0]["store"] != "memory" {
				t.Fatalf("ordinary: %v, want %q", events[0], want)
			}
			if !capture && !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(want) {
				t.Fatalf("invalid digest %q", want)
			}
			want = redact.CacheKey("custom-session:item", []byte(cfg.AppKey), capture, redact.CacheOptions{SessionPrefixes: cfg.Capture.SessionPrefixes, Store: "memory"})
			if events[1]["key"] != want {
				t.Fatalf("session: %v, want %q", events[1], want)
			}
			if events[2]["url"] != "http://127.0.0.1/items?q=[redacted]&other=[redacted]" || events[2]["host"] != "127.0.0.1" {
				t.Fatalf("http: %v", events[2])
			}
		})
	}
}
