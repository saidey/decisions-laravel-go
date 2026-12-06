package decisions

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saidey/decisions-laravel-go/redact"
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

type slowMarshaler struct{}

func (slowMarshaler) MarshalJSON() ([]byte, error) {
	time.Sleep(5 * time.Second)
	return []byte(`null`), nil
}

func TestPrivacyRecording(t *testing.T) {
	cfg := testConfig()
	cfg.Capture.Payloads = true
	cfg.Capture.PayloadExcept = []string{"bank/*"}
	f := transport.NewFake()
	c, err := New(cfg, WithTransport(f))
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.Join([]string{"password", "=", "samplevalue"}, "")
	email := strings.Join([]string{"person", "example.test"}, "@")
	events := []map[string]any{
		{"t": "log", "message": secret + " " + email, "context": map[string]any{"nested": email}},
		{"t": "cache", "key": "session:abc"}, {"t": "http", "url": "https://example.invalid/path?q=visible"},
		{"t": "query", "sql": "select * from x where name = ?", "bindings": []any{"visible"}},
		{"t": "request", "path": "/bank/transfer", "payload": map[string]any{"amount": "visible"}},
		{"t": "exception", "message": "SQLSTATE[123] visible"},
	}
	for _, event := range events {
		c.Record(context.Background(), event)
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	records := f.Batches()[0].Records
	if len(records) != len(events) {
		t.Fatalf("got %d", len(records))
	}
	if strings.Contains(string(records[0]), "samplevalue") || strings.Contains(string(records[0]), email) {
		t.Fatal(string(records[0]))
	}
	if !strings.Contains(string(records[1]), "[REDACTED]") || strings.Contains(string(records[2]), "visible") || strings.Contains(string(records[3]), "bindings") || strings.Contains(string(records[4]), "visible") || strings.Contains(string(records[5]), "visible") {
		t.Fatalf("privacy failure: %s", records)
	}
}
func TestBoundedRecordInput(t *testing.T) {
	f := transport.NewFake()
	c, _ := New(testConfig(), WithTransport(f))
	start := time.Now()
	c.Record(context.Background(), map[string]any{"t": "log", "message": strings.Repeat("x", 50<<20)})
	c.Record(context.Background(), map[string]any{"t": "log", "context": slowMarshaler{}})
	if time.Since(start) > time.Second || c.Dropped() != 1 {
		t.Fatalf("elapsed %v dropped %d", time.Since(start), c.Dropped())
	}
	c.Close(context.Background())
}
func TestClientCredentialFormatting(t *testing.T) {
	cfg := testConfig()
	id1, _ := wire.NewTraceID()
	cfg.Token = strings.Join([]string{"token", id1}, "-")
	id2, _ := wire.NewTraceID()
	cfg.AppKey = strings.Join([]string{"key", id2}, "-")
	c, _ := New(cfg, WithTransport(transport.NewFake()))
	defer c.Close(context.Background())
	for _, v := range []any{c, struct{ Client *Client }{c}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			s := fmt.Sprintf(format, v)
			if strings.Contains(s, cfg.Token) || strings.Contains(s, cfg.AppKey) {
				t.Fatal(s)
			}
		}
	}
}
func TestQueryMaskRecording(t *testing.T) {
	cfg := testConfig()
	cfg.Capture.Bindings = true
	cfg.Capture.BindingStrings = "mask"
	f := transport.NewFake()
	c, _ := New(cfg, WithTransport(f))
	c.Record(context.Background(), map[string]any{"t": "query", "sql": "select * from x where name = ?", "bindings": []any{"visible"}})
	c.Close(context.Background())
	b := string(f.Batches()[0].Records[0])
	if strings.Contains(b, "visible") || !strings.Contains(b, "?") {
		t.Fatal(b)
	}
}

func TestWireQueryAndSessionPrefix(t *testing.T) {
	cfg := testConfig()
	cfg.Capture.Bindings = true
	cfg.Capture.BindingStrings = "mask"
	f := transport.NewFake()
	c, _ := New(cfg, WithTransport(f))
	c.Record(context.Background(), wire.Query{Event: wire.Event{T: wire.TypeQuery}, SQL: "select * from x where name = ?", Bindings: []any{"visible"}})
	c.Record(context.Background(), wire.Cache{Event: wire.Event{T: wire.TypeCache}, Key: "custom:visible"})
	c.Close(context.Background())
	records := f.Batches()[0].Records
	if len(records) != 2 || strings.Contains(string(records[0]), "visible") || !strings.Contains(string(records[1]), "[REDACTED]") {
		t.Fatalf("%s", records)
	}
}

func TestRequestPayloadExcept(t *testing.T) {
	for _, tt := range []struct {
		name, path, pattern string
		capture, excluded   bool
	}{
		{"wildcard probe", "/bank/transfer", "bank/*", true, true},
		{"trailing slash", "/bank/transfer/", "bank/*", true, true},
		{"encoded slash", "/bank%2Ftransfer", "bank/*", true, true},
		{"encoded letter", "/bank/tr%61nsfer", "bank/*", true, true},
		{"root", "/", "/", true, true},
		{"empty pattern", "/", "", true, false},
		{"leading slash pattern", "/bank/transfer", "/bank/*", true, false},
		{"invalid escape", "/bank/%zz", "bank/*", true, true},
		{"query ignored", "/bank/transfer?x=1", "bank/*", true, true},
		{"exact", "/login", "login", true, true},
		{"exact boundary", "/login2", "login", true, false},
		{"case sensitive", "/Bank/transfer", "bank/*", true, false},
		{"all", "/anything/here", "*", true, true},
		{"nonmatching", "/other", "bank/*", true, false},
		{"disabled", "/other", "bank/*", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Capture.Payloads = tt.capture
			cfg.Capture.PayloadExcept = []string{tt.pattern}
			f := transport.NewFake()
			c, err := New(cfg, WithTransport(f))
			if err != nil {
				t.Fatal(err)
			}
			c.Record(context.Background(), map[string]any{"t": "request", "path": tt.path, "payload": map[string]any{"amount": "visible"}})
			if err := c.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			records := f.Batches()[0].Records
			var got map[string]any
			if err := json.Unmarshal(records[0], &got); err != nil {
				t.Fatal(err)
			}
			_, present := got["payload"]
			if present == tt.excluded {
				t.Fatalf("payload present = %v: %s", present, records[0])
			}
		})
	}
}

func TestPayloadExcluded(t *testing.T) {
	for _, tt := range []struct {
		path, pattern string
		excluded      bool
	}{
		{"/bank/transfer/", "bank/*", true},
		{"/bank%2Ftransfer", "bank/*", true},
		{"/bank/tr%61nsfer", "bank/*", true},
		{"/", "/", true},
		{"/", "", false},
		{"/bank/transfer", "/bank/*", false},
		{"/Bank/transfer", "bank/*", false},
		{"/bank/%zz", "bank/*", true},
		{"/login", "login", true},
		{"/login2", "login", false},
		{"/anything", "*", true},
		{"/login?next=/other", "login", true},
	} {
		t.Run(tt.path+" pattern="+tt.pattern, func(t *testing.T) {
			if got := payloadExcluded(tt.path, []string{tt.pattern}); got != tt.excluded {
				t.Fatalf("excluded = %v, want %v", got, tt.excluded)
			}
		})
	}
}

func TestCyclicRecordInput(t *testing.T) {
	type node struct{ Next *node }
	n := &node{}
	n.Next = n
	m := map[string]any{}
	m["self"] = m
	s := make([]any, 1)
	s[0] = s
	var root any
	root = &root
	for name, input := range map[string]any{"struct pointer": map[string]any{"t": "log", "context": n}, "map interface": map[string]any{"t": "log", "context": m}, "slice": map[string]any{"t": "log", "context": s}, "root pointer interface": root} {
		t.Run(name, func(t *testing.T) {
			c, err := New(testConfig(), WithTransport(transport.NewFake()))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(context.Background())
			done := make(chan struct{})
			go func() { c.Record(context.Background(), input); close(done) }()
			select {
			case <-done:
				if c.Dropped() != 1 {
					t.Fatalf("dropped %d", c.Dropped())
				}
			case <-time.After(100 * time.Millisecond):
				t.Fatal("Record did not return")
			}
		})
	}
}

func TestSecurityReviewPrivacy(t *testing.T) {
	for _, capture := range []bool{false, true} {
		t.Run(fmt.Sprint(capture), func(t *testing.T) {
			cfg := testConfig()
			cfg.Capture.Payloads = true
			cfg.AppKey = "synthetic"
			cfg.Security.Capture = capture
			f := transport.NewFake()
			c, err := New(cfg, WithTransport(f))
			if err != nil {
				t.Fatal(err)
			}
			for _, typ := range []string{"request", "unknown"} {
				c.Record(context.Background(), map[string]any{"t": typ, "ip": "192.0.2.1", "ua": "synthetic-agent", "payload": map[string]any{"new_password": "abc", "CLIENT_SECRET": 123, "card_number": 12, "nested": []any{map[string]any{"recovery_code": "xyz", "national_id": "abc"}}, "bytes": []byte("password=abc"), "secret_bytes": []byte("abc")}})
			}
			c.Record(context.Background(), map[string]any{"t": "cache", "key": "short-id:metadata", "store": "redis"})
			c.Record(context.Background(), map[string]any{"t": "security", "ip": "192.0.2.1", "ua": "synthetic-agent"})
			if err := c.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			records := f.Batches()[0].Records
			if len(records) != 4 {
				t.Fatalf("records %d", len(records))
			}
			for i := 0; i < 2; i++ {
				var m map[string]any
				if err := json.Unmarshal(records[i], &m); err != nil {
					t.Fatal(err)
				}
				p := m["payload"].(map[string]any)
				for _, k := range []string{"new_password", "CLIENT_SECRET", "card_number", "secret_bytes", "bytes"} {
					if p[k] != "[REDACTED]" {
						t.Errorf("%s: %v", k, p[k])
					}
				}
				nested := p["nested"].([]any)[0].(map[string]any)
				if nested["recovery_code"] != "[REDACTED]" || nested["national_id"] != "[REDACTED]" {
					t.Fatal(nested)
				}
				if i == 0 && ((m["ip"] != nil) != capture || (m["ua"] != nil) != capture) {
					t.Fatal(m)
				}
			}
			var cache, security map[string]any
			json.Unmarshal(records[2], &cache)
			json.Unmarshal(records[3], &security)
			key, ok := cache["key"].(string)
			if !ok || len(key) != 12 || strings.Trim(key, "0123456789abcdef") != "" {
				t.Fatal(cache)
			}
			if (security["ip"] != nil) != capture || (security["ua"] != nil) != capture {
				t.Fatal(security)
			}
		})
	}
}

func TestClientIdentityPrivacy(t *testing.T) {
	for _, capture := range []bool{false, true} {
		for _, custom := range []bool{false, true} {
			t.Run(fmt.Sprintf("capture=%v/custom=%v", capture, custom), func(t *testing.T) {
				cfg := testConfig()
				cfg.Security.Capture = capture
				f := transport.NewFake()
				opts := []Option{WithTransport(f)}
				if custom {
					opts = append(opts, WithRedactor(redact.New(redact.Options{Fields: []string{"ip"}, CaptureSecurity: capture})))
				}
				c, err := New(cfg, opts...)
				if err != nil {
					t.Fatal(err)
				}
				identity := map[string]any{"ip": "192.0.2.10", "ua": "agent", "user_agent": "agent", "client_ip": "192.0.2.10", "remote_addr": "192.0.2.10"}
				c.Record(context.Background(), map[string]any{"t": "log", "ip": "192.0.2.10", "ua": "agent", "user_agent": "agent", "client_ip": "192.0.2.10", "remote_addr": "192.0.2.10", "context": identity})
				c.Record(context.Background(), map[string]any{"t": "exception", "context": map[string]any{"client_ip": "192.0.2.10"}})
				for _, typ := range []string{"request", "security"} {
					c.Record(context.Background(), map[string]any{"t": typ, "ip": "2001:db8::10", "ua": "agent", "context": identity})
				}
				if err := c.Close(context.Background()); err != nil {
					t.Fatal(err)
				}
				records := f.Batches()[0].Records
				if len(records) != 4 {
					t.Fatalf("records: %d", len(records))
				}
				if strings.Contains(string(records[0]), "192.0.2.10") || strings.Contains(string(records[1]), "192.0.2.10") {
					t.Fatal("raw IP in batch")
				}
				var log, exception map[string]any
				if err := json.Unmarshal(records[0], &log); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(records[1], &exception); err != nil {
					t.Fatal(err)
				}
				for key := range identity {
					if log[key] != redact.Marker || log["context"].(map[string]any)[key] != redact.Marker {
						t.Fatalf("%s: %v", key, log)
					}
				}
				if exception["context"].(map[string]any)["client_ip"] != redact.Marker {
					t.Fatal(exception)
				}
				for _, record := range records[2:] {
					var event map[string]any
					if err := json.Unmarshal(record, &event); err != nil {
						t.Fatal(err)
					}
					if capture && event["ip"] != "2001:db8::10" {
						t.Fatal(event)
					}
					if !capture && (event["ip"] != nil || event["ua"] != nil) {
						t.Fatal(event)
					}
					for key := range identity {
						if event["context"].(map[string]any)[key] != redact.Marker {
							t.Fatal(event)
						}
					}
				}
			})
		}
	}
}

func TestTraceEntropyFailureDropsRecords(t *testing.T) {
	original := newTraceID
	defer func() { newTraceID = original }()
	newTraceID = func() (string, error) { return "", errors.New("entropy failure") }
	f := transport.NewFake()
	c, _ := New(testConfig(), WithTransport(f))
	ctx, id := WithTrace(context.Background())
	if id != "" {
		t.Fatal(id)
	}
	c.Record(ctx, map[string]any{"t": "request"})
	ctx, end := WithPhase(context.Background(), "phase")
	end()
	c.Record(ctx, map[string]any{"t": "request"})
	if c.Dropped() != 2 || TraceFrom(ctx) != "" || len(PhasesFrom(ctx)) != 0 {
		t.Fatal(c.Dropped())
	}
	c.Close(context.Background())
	if len(f.Batches()) != 0 {
		t.Fatal("exported")
	}
}

type privacyBlob []byte

func (privacyBlob) String() string { panic("must not call String") }

type privacyKey string

type privacyContainer struct {
	Data   privacyBlob `json:"data"`
	hidden string
}

func TestPrivacyWalkNestedBytes(t *testing.T) {
	cfg := testConfig()
	cfg.Capture.Payloads = true
	cfg.AppKey = "synthetic"
	f := transport.NewFake()
	c, err := New(cfg, WithTransport(f))
	if err != nil {
		t.Fatal(err)
	}
	secret := "syntheticSecretExample"
	payload := map[string]any{"array": [1][]byte{[]byte(secret)}, "slice": []any{[]byte(secret)}, "map": map[string]privacyBlob{"data": privacyBlob(secret)}, "struct": privacyContainer{Data: privacyBlob(secret)}, "typed": map[string]fmt.Stringer{"data": privacyBlob(secret)}, "named": map[privacyKey]privacyBlob{"data": privacyBlob(secret)}, "raw": json.RawMessage(secret)}
	c.Record(context.Background(), map[string]any{"t": "request", "payload": payload})
	c.Record(context.Background(), map[string]any{"t": "cache", "store": "redis", "key": "short-id"})
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	records := f.Batches()[0].Records
	if len(records) != 2 {
		t.Fatalf("records: %d", len(records))
	}
	var got map[string]any
	if err := json.Unmarshal(records[0], &got); err != nil {
		t.Fatal(err)
	}
	p := got["payload"].(map[string]any)
	for _, v := range []any{p["array"].([]any)[0], p["slice"].([]any)[0], p["map"].(map[string]any)["data"], p["struct"].(map[string]any)["data"], p["typed"].(map[string]any)["data"], p["named"].(map[string]any)["data"], p["raw"]} {
		if v != "[REDACTED]" {
			t.Fatalf("got %#v", v)
		}
	}
	if strings.Contains(string(records[0]), secret) || strings.Contains(string(records[0]), base64.StdEncoding.EncodeToString([]byte(secret))) || strings.Contains(string(records[1]), "short-id") {
		t.Fatal("secret leaked")
	}
}

func FuzzPrivacyWalk(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128 {
			data = data[:128]
		}
		const secret = "syntheticSecretExample"
		var value any = privacyBlob(secret)
		for _, b := range data {
			switch b % 7 {
			case 0:
				value = []any{value, []byte(secret)}
			case 1:
				value = [2]any{value, privacyBlob(secret)}
			case 2:
				value = map[string]any{"value": value, "password": secret}
			case 3:
				value = &value
			case 4:
				value = map[string]fmt.Stringer{"data": privacyBlob(secret)}
			case 5:
				value = privacyContainer{Data: privacyBlob(secret)}
			case 6:
				value = json.RawMessage(`{"password":"syntheticSecretExample"}`)
			}
		}
		wireInput := wire.Request{Event: wire.Event{T: wire.TypeRequest}, Payload: json.RawMessage(data)}
		if wireResult, ok := privacyWalk(wireInput); ok {
			r := redact.New(redact.Options{CapturePayloads: true, ScrubValues: true})
			if encoded, ok := r.Record(wireResult); ok && strings.Contains(string(encoded), base64.StdEncoding.EncodeToString(data)) && len(data) > 8 && !json.Valid(data) {
				t.Fatal("invalid raw JSON encoded as base64")
			}
		}
		start := time.Now()
		result, ok := privacyWalk(map[string]any{"t": "request", "payload": value})
		if time.Since(start) > time.Second {
			t.Fatal("walk exceeded bound")
		}
		if !ok {
			return
		}
		r := redact.New(redact.Options{CapturePayloads: true, ScrubValues: true})
		encoded, ok := r.Record(result)
		if !ok {
			return
		}
		if strings.Contains(string(encoded), secret) || strings.Contains(string(encoded), base64.StdEncoding.EncodeToString([]byte(secret))) {
			t.Fatal("secret leaked")
		}
	})
}

func TestWireRawMessagePrivacyAndFidelity(t *testing.T) {
	cfg := testConfig()
	cfg.Capture.Payloads = true
	cfg.Security.Capture = true
	f := transport.NewFake()
	c, err := New(cfg, WithTransport(f))
	if err != nil {
		t.Fatal(err)
	}
	c.Record(context.Background(), wire.Request{Event: wire.Event{T: wire.TypeRequest}, Payload: json.RawMessage(`{"password":"syntheticSecretExample","note":"password=syntheticSecretExample","count":12345678901234567890}`), IP: json.RawMessage(`"192.0.2.1"`), UA: json.RawMessage(`"synthetic-agent"`)})
	c.Record(context.Background(), wire.Security{Event: wire.Event{T: wire.TypeSecurity}, IP: nil, UA: json.RawMessage(`null`), App: &wire.SecurityApp{Debug: json.RawMessage(`false`), Env: json.RawMessage(`"test"`)}})
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	records := f.Batches()[0].Records
	if len(records) != 2 {
		t.Fatalf("records: %d", len(records))
	}
	var request map[string]any
	dec := json.NewDecoder(strings.NewReader(string(records[0])))
	dec.UseNumber()
	if err := dec.Decode(&request); err != nil {
		t.Fatal(err)
	}
	payload := request["payload"].(map[string]any)
	if payload["password"] != redact.Marker || payload["note"] != redact.Marker || payload["count"] != json.Number("12345678901234567890") || request["ip"] != "192.0.2.1" || request["ua"] != "synthetic-agent" {
		t.Fatalf("request: %#v", request)
	}
	if strings.Contains(string(records[0]), "syntheticSecretExample") || strings.Contains(string(records[0]), base64.StdEncoding.EncodeToString([]byte("syntheticSecretExample"))) {
		t.Fatal("secret leaked")
	}
	var security map[string]any
	if err := json.Unmarshal(records[1], &security); err != nil {
		t.Fatal(err)
	}
	if security["ip"] != nil || security["ua"] != nil || security["app"].(map[string]any)["debug"] != false {
		t.Fatalf("security: %#v", security)
	}
}

func TestPrivacyPrimitiveFidelity(t *testing.T) {
	stamp := time.Date(2026, 12, 6, 1, 2, 3, 123456789, time.UTC)
	input := map[string]any{"t": "log", "signed": int64(9223372036854775807), "unsigned": uint64(18446744073709551615), "number": json.Number("12345678901234567890"), "time": stamp}
	f := transport.NewFake()
	c, err := New(testConfig(), WithTransport(f))
	if err != nil {
		t.Fatal(err)
	}
	c.Record(context.Background(), input)
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	dec := json.NewDecoder(strings.NewReader(string(f.Batches()[0].Records[0])))
	dec.UseNumber()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"signed": json.Number("9223372036854775807"), "unsigned": json.Number("18446744073709551615"), "number": json.Number("12345678901234567890"), "time": stamp.Format(time.RFC3339Nano)} {
		if got[k] != want {
			t.Errorf("%s: got %v want %v", k, got[k], want)
		}
	}
}

func TestRecordTimestamps(t *testing.T) {
	f := transport.NewFake()
	c, err := New(testConfig(), WithTransport(f), WithClock(func() time.Time { return time.Unix(999, 0) }))
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []map[string]any{
		{"t": "security", "at": int64(123), "ts": int64(456)},
		{"t": "security", "at": json.Number("789"), "ts": uint64(987)},
		{"t": "security"},
	} {
		c.Record(context.Background(), event)
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	records := f.Batches()[0].Records
	for i, want := range [][2]float64{{123, 456}, {789, 987}, {999, 999}} {
		var got struct {
			At float64 `json:"at"`
			TS float64 `json:"ts"`
		}
		if err := json.Unmarshal(records[i], &got); err != nil {
			t.Fatal(err)
		}
		if got.At != want[0] || got.TS != want[1] {
			t.Fatalf("record %d: %+v", i, got)
		}
	}
}

func TestOversizedJSONNumberDropped(t *testing.T) {
	c, err := New(testConfig(), WithTransport(transport.NewFake()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	number := json.Number(strings.Repeat("1", 1_000_000))
	start := time.Now()
	c.Record(context.Background(), map[string]any{"t": "log", "context": number})
	if elapsed := time.Since(start); elapsed > time.Second || c.Dropped() != 1 {
		t.Fatalf("elapsed %v dropped %d", elapsed, c.Dropped())
	}
}
