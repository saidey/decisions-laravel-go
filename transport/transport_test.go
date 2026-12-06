package transport

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/saidey/decisions-laravel-go/wire"
)

func client(t *testing.T, url string, opts ...Option) (*HTTP, string) {
	t.Helper()
	id, err := wire.NewTraceID()
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Join([]string{"synthetic", id}, "-")
	h, err := NewHTTP(url, token, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return h, token
}
func TestSendRoundTrip(t *testing.T) {
	var token string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/ingest/v1" || r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "gzip" || r.UserAgent() != "decisions-laravel-go/"+Version {
			t.Errorf("unexpected request headers or path")
		}
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		defer gz.Close()
		var b wire.Batch
		if err = json.NewDecoder(gz).Decode(&b); err != nil || len(b.Records) != 1 {
			t.Errorf("decode: %v, %+v", err, b)
		}
		w.WriteHeader(202)
		fmt.Fprint(w, `{"written":1,"queued":2,"dropped":3}`)
	}))
	defer s.Close()
	var h *HTTP
	h, token = client(t, s.URL)
	got, err := h.Send(context.Background(), wire.Batch{V: 1, Records: []json.RawMessage{json.RawMessage(`{}`)}})
	if err != nil || got != (wire.Result{Written: 1, Queued: 2, Dropped: 3}) {
		t.Fatalf("%+v %v", got, err)
	}
}
func TestStatusesAndRedirect(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	var status int
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status == 302 {
			http.Redirect(w, r, target.URL, 302)
			return
		}
		w.WriteHeader(status)
		fmt.Fprint(w, r.Header.Get("Authorization"))
	}))
	defer s.Close()
	h, token := client(t, s.URL)
	for _, status = range []int{302, 401, 403, 413, 422, 429, 500, 503} {
		_, err := h.Send(context.Background(), wire.Batch{})
		var se *StatusError
		if !errors.As(err, &se) || se.Code != status || strings.Contains(err.Error(), token) {
			t.Errorf("status %d: %v", status, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("redirect followed")
	}
}
func TestLimits(t *testing.T) {
	var hits atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(202) }))
	defer s.Close()
	h, _ := client(t, s.URL)
	b := wire.Batch{Records: make([]json.RawMessage, wire.MaxRecords)}
	for i := range b.Records {
		b.Records[i] = json.RawMessage(`{}`)
	}
	if _, err := h.Send(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	b.Records = append(b.Records, json.RawMessage(`{}`))
	if _, err := h.Send(context.Background(), b); err == nil {
		t.Fatal("record limit")
	} else {
		var large *ErrBatchTooLarge
		if !errors.As(err, &large) {
			t.Fatal(err)
		}
	}
	b = wire.Batch{Records: []json.RawMessage{json.RawMessage(`""`)}}
	raw, _ := json.Marshal(b)
	n := wire.MaxBatchBytes - len(raw)
	b.Records[0] = json.RawMessage(`"` + strings.Repeat("a", n) + `"`)
	if _, err := h.Send(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	b.Records[0] = json.RawMessage(`"` + strings.Repeat("a", n+1) + `"`)
	if _, err := h.Send(context.Background(), b); err == nil {
		t.Fatal("byte limit")
	} else {
		var large *ErrBatchTooLarge
		if !errors.As(err, &large) {
			t.Fatal(err)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("requests: %d", hits.Load())
	}
}
func TestTimeout(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(1100 * time.Millisecond) }))
	defer s.Close()
	h, _ := client(t, s.URL)
	start := time.Now()
	_, err := h.Send(context.Background(), wire.Batch{})
	if err == nil || time.Since(start) > 1200*time.Millisecond {
		t.Fatalf("timeout %v after %v", err, time.Since(start))
	}
}
func TestSecurity(t *testing.T) {
	var hits atomic.Int32
	id, err := wire.NewTraceID()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == "GET" {
			fmt.Fprint(w, `{"refresh":60,"blocks":[],"commands":[]}`)
			return
		}
		if r.URL.Path != "/ingest/v1/security/commands/"+id {
			t.Error(r.URL.Path)
		}
		var a wire.Ack
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil || a.Status != "done" {
			t.Errorf("ack %+v %v", a, err)
		}
		w.WriteHeader(204)
	}))
	defer s.Close()
	h, _ := client(t, s.URL)
	feed, err := h.FetchSecurity(context.Background())
	if err != nil || feed.Refresh != 60 {
		t.Fatalf("%+v %v", feed, err)
	}
	if err = h.Ack(context.Background(), "bad/id", wire.Ack{Status: "done", Result: "ok"}); err == nil {
		t.Fatal("bad id")
	}
	if err = h.Ack(context.Background(), id, wire.Ack{}); err == nil {
		t.Fatal("bad ack")
	}
	if hits.Load() != 1 {
		t.Fatal("invalid ack sent")
	}
	if err = h.Ack(context.Background(), id, wire.Ack{Status: "done", Result: "ok"}); err != nil {
		t.Fatal(err)
	}
}
func TestBaseURL(t *testing.T) {
	for _, u := range []string{"http://example.com", "ftp://localhost", "https://user@localhost", "https://example.com/?q=x"} {
		if _, err := NewHTTP(u, ""); err == nil {
			t.Errorf("accepted %s", u)
		}
	}
	for _, u := range []string{"https://example.com", "http://localhost:80", "http://127.0.0.1", "http://[::1]"} {
		if _, err := NewHTTP(u, ""); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}
func TestFake(t *testing.T) {
	failure := errors.New("failure")
	f := NewFake(FakeResponse{Result: wire.Result{Dropped: 1}}, FakeResponse{Err: failure})
	b := wire.Batch{Records: []json.RawMessage{json.RawMessage(`{}`)}}
	result, err := f.Send(context.Background(), b)
	if err != nil || result.Dropped != 1 {
		t.Fatal(result, err)
	}
	if _, err = f.Send(context.Background(), b); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	b.Records[0][0] = 'x'
	snapshots := f.Batches()
	snapshots[0].Records[0][0] = 'x'
	if string(f.Batches()[0].Records[0]) != "{}" {
		t.Fatal("batch alias")
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); f.Send(context.Background(), wire.Batch{}); _ = f.Batches() }()
	}
	wg.Wait()
}

func TestCredentialFormatting(t *testing.T) {
	h, token := client(t, "http://localhost")
	for _, v := range []any{h, struct{ Transport *HTTP }{h}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if s := fmt.Sprintf(format, v); strings.Contains(s, token) {
				t.Fatal(s)
			}
		}
	}
}
func TestOversizedResponses(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		t.Run(fmt.Sprint(compressed), func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if compressed {
					w.Header().Set("Content-Encoding", "gzip")
					z := gzip.NewWriter(w)
					defer z.Close()
					fmt.Fprint(z, strings.Repeat(" ", 1024*1024+1))
					return
				}
				fmt.Fprint(w, strings.Repeat(" ", 1024*1024+1))
			}))
			defer s.Close()
			h, _ := client(t, s.URL)
			_, err := h.Send(context.Background(), wire.Batch{})
			var tooLarge *ResponseTooLarge
			if !errors.As(err, &tooLarge) || tooLarge.Limit != 64*1024 {
				t.Fatalf("send: %v", err)
			}
			_, err = h.FetchSecurity(context.Background())
			if !errors.As(err, &tooLarge) || tooLarge.Limit != 1024*1024 {
				t.Fatalf("feed: %v", err)
			}
		})
	}
}
