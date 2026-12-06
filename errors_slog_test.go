package decisions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/saidey/decisions-laravel-go/transport"
)

type frameError struct{ frames []runtime.Frame }

func (e frameError) Error() string           { return "failure" }
func (e frameError) Frames() []runtime.Frame { return e.frames }
func collected(t *testing.T, c *Client, f *transport.Fake) []map[string]any {
	t.Helper()
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var result []map[string]any
	for _, b := range f.Batches() {
		for _, raw := range b.Records {
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			result = append(result, m)
		}
	}
	return result
}
func TestErrorFramesAndSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source.go")
	if err := os.WriteFile(path, []byte("first\nsecond\nthird\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, capture := range []bool{false, true} {
		t.Run(fmt.Sprint(capture), func(t *testing.T) {
			cfg := testConfig()
			cfg.Capture.Source = capture
			cfg.UserDetails = true
			f := transport.NewFake()
			c, _ := New(cfg, WithTransport(f), WithModulePrefix("app/module"))
			frames := make([]runtime.Frame, 35)
			for i := range frames {
				frames[i] = runtime.Frame{File: path, Line: 2, Function: "app/module/pkg.Run"}
			}
			ctx := WithUser(context.Background(), "42", "name", "mail")
			c.CaptureError(ctx, frameError{frames})
			c.CaptureError(ctx, errors.New("fresh"))
			events := collected(t, c, f)
			if len(events) != 2 {
				t.Fatal(len(events))
			}
			fs := events[0]["trace_frames"].([]any)
			if len(fs) != 30 {
				t.Fatal(len(fs))
			}
			first := fs[0].(map[string]any)
			if first["in_app"] != true || events[0]["user"] != "42" {
				t.Fatal(events[0])
			}
			_, has := first["source"]
			if has != capture {
				t.Fatal(first)
			}
			if capture && first["source"].(map[string]any)["2"] != "second" {
				t.Fatal(first)
			}
			fresh := events[1]["trace_frames"].([]any)
			if len(fresh) == 0 || !strings.Contains(fresh[0].(map[string]any)["function"].(string), "TestErrorFramesAndSource") {
				t.Fatal(fresh)
			}
		})
	}
}
func TestRecoverAndIgnoredType(t *testing.T) {
	cfg := testConfig()
	cfg.IgnoreErrors = []string{"decisions.frameError"}
	f := transport.NewFake()
	c, _ := New(cfg, WithTransport(f))
	c.CaptureError(context.Background(), fmt.Errorf("outer: %w", frameError{}))
	func() {
		defer func() {
			if recover() != "panic" {
				t.Error("panic lost")
			}
		}()
		defer Recover(context.Background(), c)
		panic("panic")
	}()
	ev := collected(t, c, f)
	if len(ev) != 1 || ev[0]["message"] != "panic" {
		t.Fatal(ev)
	}
}
func TestSlogCapture(t *testing.T) {
	f := transport.NewFake()
	c, _ := New(testConfig(), WithTransport(f))
	var output bytes.Buffer
	handler := NewSlogHandler(c, slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}), WithSlogLevel(slog.LevelWarn), WithSlogChannel("default"))
	logger := slog.New(handler).With("logger", "worker").WithGroup("request").With("method", "GET")
	logger.Info("forward only")
	logger.Warn("captured", slog.Group("nested", slog.String("password", "hidden"), slog.String("ok", "value")))
	logger.Log(withClientContext(context.Background()), slog.LevelWarn, "internal")
	events := collected(t, c, f)
	if len(events) != 1 {
		t.Fatal(events)
	}
	if events[0]["channel"] != "worker" {
		t.Fatal(events)
	}
	request := events[0]["context"].(map[string]any)["request"].(map[string]any)
	nested := request["nested"].(map[string]any)
	if request["method"] != "GET" || nested["password"] != "[REDACTED]" {
		t.Fatal(request)
	}
	if strings.Count(output.String(), "\n") != 3 {
		t.Fatal(output.String())
	}
}
func TestConcurrentSlog(t *testing.T) {
	f := transport.NewFake()
	c, _ := New(testConfig(), WithTransport(f))
	l := slog.New(NewSlogHandler(c, slog.NewTextHandler(&lockedBuffer{}, nil)))
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				l.Info("message", "value", j)
			}
		}()
	}
	wg.Wait()
	if n := len(collected(t, c, f)); n != 400 {
		t.Fatal(n)
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

type pcError struct{ pcs []uintptr }

func (e pcError) Error() string         { return "pc error" }
func (e pcError) StackTrace() []uintptr { return e.pcs }
func TestPCStackAndSwallow(t *testing.T) {
	f := transport.NewFake()
	c, _ := New(testConfig(), WithTransport(f), WithSwallowedPanics(), WithModulePrefix("unrelated"))
	pcs := make([]uintptr, 10)
	n := runtime.Callers(1, pcs)
	c.CaptureError(context.Background(), pcError{pcs[:n]})
	func() { defer Recover(context.Background(), c); panic(errors.New("swallowed")) }()
	events := collected(t, c, f)
	if len(events) != 2 {
		t.Fatal(events)
	}
	frame := events[0]["trace_frames"].([]any)[0].(map[string]any)
	if !strings.Contains(frame["function"].(string), "TestPCStackAndSwallow") || frame["in_app"] != false {
		t.Fatal(frame)
	}
}
func TestSlogContextLimit(t *testing.T) {
	f := transport.NewFake()
	c, _ := New(testConfig(), WithTransport(f))
	l := slog.New(NewSlogHandler(c, slog.NewTextHandler(&lockedBuffer{}, nil)))
	args := make([]any, 0, 20)
	for i := 0; i < 10; i++ {
		args = append(args, fmt.Sprint(i), strings.Repeat("x ", 2500))
	}
	l.Info(strings.Repeat("m ", 10000), args...)
	events := collected(t, c, f)
	if len(events) != 1 {
		t.Fatal(len(events))
	}
	if len(events[0]["message"].(string)) != 16384 || events[0]["context"].(map[string]any)["truncated"] != true {
		t.Fatal(events[0])
	}
}
