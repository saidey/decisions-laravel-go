package decisions

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saidey/decisions-laravel-go/transport"
	"github.com/saidey/decisions-laravel-go/wire"
)

func TestSecurityCaptureAndGates(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig()
	f := transport.NewFake()
	c, _ := New(cfg, WithTransport(f))
	before := runtime.NumGoroutine()
	stop := StartSecurityFeed(ctx, c, SecurityHandlers{})
	RecordFailedLogin(ctx, c, SecurityContext{IP: "192.0.2.42"}, "person@example.test")
	stop()
	if runtime.NumGoroutine() != before {
		t.Fatal("disabled feed started a goroutine")
	}
	_ = c.Flush(ctx)
	rawOff, _ := json.Marshal(f.Batches())
	if strings.Contains(string(rawOff), "192.0.2.42") {
		t.Fatal("disabled capture exported IP")
	}
	if len(f.Batches()) != 0 {
		t.Fatal("disabled capture recorded")
	}
	_ = c.Close(ctx)
	cfg.Security.Capture = true
	f = transport.NewFake()
	c, _ = New(cfg, WithTransport(f))
	RecordFailedLogin(ctx, c, SecurityContext{Guard: "web"}, " Person@Example.Test ")
	_ = c.Close(ctx)
	raw, _ := json.Marshal(f.Batches())
	mac := hmac.New(sha256.New, []byte(cfg.Token))
	mac.Write([]byte("person@example.test"))
	if strings.Contains(string(raw), "person@example.test") || !strings.Contains(string(raw), hex.EncodeToString(mac.Sum(nil))) {
		t.Fatalf("hash missing or raw identifier present: %s", raw)
	}
}

func TestSecurityFeed(t *testing.T) {
	var mu sync.Mutex
	acks := map[string]wire.Ack{}
	calls := 0
	logoutCalls := 0
	fetches := 0
	now := time.Now().Unix()
	ids := []string{"018f0000-0000-7000-8000-000000000001", "018f0000-0000-7000-8000-000000000002", "018f0000-0000-7000-8000-000000000003", "018f0000-0000-7000-8000-000000000004"}
	done := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			mu.Lock()
			fetches++
			mu.Unlock()
			json.NewEncoder(w).Encode(wire.Feed{Refresh: 1, Blocks: []wire.Block{{Value: "192.0.2.0/24", ExpiresAt: now + 100}, {Value: "192.0.2.0/8", ExpiresAt: now + 100}, {Value: "bad", ExpiresAt: now + 100}}, Commands: []wire.Command{{ID: ids[0], Type: "logout_user", User: json.RawMessage(`"user"`), IssuedAt: now}, {ID: ids[1], Type: "unknown", IssuedAt: now}, {ID: ids[2], Type: "logout_user", IssuedAt: now - 601}, {ID: ids[3], Type: "disable_user", User: json.RawMessage(`"user"`), IssuedAt: now}}})
			return
		}
		var a wire.Ack
		_ = json.NewDecoder(r.Body).Decode(&a)
		mu.Lock()
		acks[strings.TrimPrefix(r.URL.Path, "/ingest/v1/security/commands/")] = a
		if len(acks) == 4 {
			select {
			case done <- struct{}{}:
			default:
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	tr, _ := transport.NewHTTP(server.URL, "synthetic")
	cfg := testConfig()
	cfg.Security.Enforce = true
	c, _ := New(cfg, WithTransport(tr))
	ctx, cancel := context.WithCancel(context.Background())
	stop := StartSecurityFeed(ctx, c, SecurityHandlers{OnBlockIP: func(context.Context, string, time.Time) error { mu.Lock(); calls++; mu.Unlock(); return nil }, OnLogoutUser: func(context.Context, string) error { mu.Lock(); logoutCalls++; mu.Unlock(); return nil }})
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("feed timeout")
	}
	time.Sleep(1200 * time.Millisecond)
	cancel()
	stop()
	_ = c.Close(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if fetches < 2 || logoutCalls != 1 || calls != 1 || acks[ids[0]].Status != "done" || acks[ids[1]].Result != "unsupported" || acks[ids[2]].Result != "stale" || acks[ids[3]].Result != "unsupported" {
		t.Fatalf("fetches %d logout calls %d block calls %d acks %+v", fetches, logoutCalls, calls, acks)
	}
}

func TestSecurityFeedSlowServerCancellation(t *testing.T) {
	entered := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done() }))
	defer server.Close()
	tr, _ := transport.NewHTTP(server.URL, "synthetic", transport.WithTimeout(time.Second))
	cfg := testConfig()
	cfg.Security.Enforce = true
	c, _ := New(cfg, WithTransport(tr))
	stop := StartSecurityFeed(context.Background(), c, SecurityHandlers{})
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no request")
	}
	finished := make(chan struct{})
	go func() { stop(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("stop stalled")
	}
	_ = c.Close(context.Background())
}

func TestSecurityFeedCapacityAndOverlap(t *testing.T) {
	cfg := testConfig()
	cfg.Security.Enforce = true
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var mu sync.Mutex
	calls, fetches, acks := 0, 0, 0
	id := "018f0000-0000-7000-8000-000000000999"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Method == "GET" {
			fetches++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(wire.Feed{Refresh: 1, Commands: []wire.Command{{ID: id, Type: "logout_user", User: json.RawMessage(`"user"`), IssuedAt: time.Now().Unix()}}})
			return
		}
		acks++
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	tr, _ := transport.NewHTTP(server.URL, "synthetic")
	c, _ := New(cfg, WithTransport(tr))
	defer c.Close(context.Background())
	handler := SecurityHandlers{OnLogoutUser: func(context.Context, string) error {
		mu.Lock()
		calls++
		mu.Unlock()
		entered <- struct{}{}
		<-release
		return nil
	}}
	stop1 := StartSecurityFeed(context.Background(), c, handler)
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("callback not entered")
	}
	stop2 := StartSecurityFeed(context.Background(), c, handler)
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := fetches
		mu.Unlock()
		if n >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second poll missing")
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	stop2()
	stop1()
	mu.Lock()
	if calls != 1 {
		t.Fatalf("calls %d", calls)
	}
	mu.Unlock()
	c.securitySeen.Lock()
	previous := c.securitySeen.commands
	c.securitySeen.commands = make(map[string]securityOutcome)
	for i := 0; i < 4096; i++ {
		c.securitySeen.commands[fmt.Sprint(i)] = securityOutcome{expires: time.Now().Add(time.Hour)}
	}
	c.securitySeen.Unlock()
	defer func() { c.securitySeen.Lock(); c.securitySeen.commands = previous; c.securitySeen.Unlock() }()
	before := fetches
	stop3 := StartSecurityFeed(context.Background(), c, handler)
	deadline = time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := fetches
		mu.Unlock()
		if n >= before+2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("capacity poll missing")
		}
		time.Sleep(time.Millisecond)
	}
	stop3()
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 || acks > 1 {
		t.Fatalf("calls=%d acks=%d", calls, acks)
	}
}

func TestSecurityCommandStorePerClient(t *testing.T) {
	c1, _ := New(testConfig(), WithTransport(transport.NewFake()))
	c2, _ := New(testConfig(), WithTransport(transport.NewFake()))
	defer c1.Close(context.Background())
	defer c2.Close(context.Background())
	now := time.Now()
	const id = "018f0000-0000-7000-8000-000000000001"
	if _, reserved, _ := reserveSecurityCommand(c1, id, now); !reserved {
		t.Fatal("first client failed to reserve")
	}
	if _, reserved, exists := reserveSecurityCommand(c1, id, now); reserved || !exists {
		t.Fatal("same client failed to deduplicate")
	}
	if _, reserved, _ := reserveSecurityCommand(c2, id, now); !reserved {
		t.Fatal("second client shared reservation")
	}
}
