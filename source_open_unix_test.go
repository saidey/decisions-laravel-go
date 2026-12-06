//go:build unix

package decisions

import (
	"context"
	"github.com/saidey/decisions-laravel-go/transport"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSourceLinesFileGuards(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	cfg := testConfig()
	cfg.Capture.Source = true
	fake := transport.NewFake()
	client, err := New(cfg, WithTransport(fake))
	if err != nil {
		t.Fatal(err)
	}
	doneCapture := make(chan struct{})
	go func() {
		client.CaptureError(context.Background(), frameError{[]runtime.Frame{{File: fifo, Line: 1}}})
		close(doneCapture)
	}()
	select {
	case <-doneCapture:
	case <-time.After(time.Second):
		t.Fatal("CaptureError blocked on FIFO")
	}
	events := collected(t, client, fake)
	frame := events[0]["trace_frames"].([]any)[0].(map[string]any)
	if _, ok := frame["source"]; ok {
		t.Fatal("FIFO source was captured")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fifo, link} {
		done := make(chan map[string]string, 1)
		go func() { done <- sourceLines(path, 1) }()
		select {
		case source := <-done:
			if source != nil {
				t.Fatalf("%s: %v", path, source)
			}
		case <-time.After(time.Second):
			t.Fatalf("source read blocked: %s", path)
		}
	}
	large := filepath.Join(dir, "large")
	if err := os.WriteFile(large, []byte(strings.Repeat("x", 1024*1024+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if sourceLines(large, 1) != nil {
		t.Fatal("oversized source read")
	}
	normal := filepath.Join(dir, "normal")
	if err := os.WriteFile(normal, []byte(strings.Repeat("line\n", 20)), 0600); err != nil {
		t.Fatal(err)
	}
	lines := sourceLines(normal, 10)
	if len(lines) != 11 || lines["5"] != "line" || lines["15"] != "line" {
		t.Fatalf("unexpected source: %v", lines)
	}
}
