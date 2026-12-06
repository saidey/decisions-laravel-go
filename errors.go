package decisions

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/saidey/decisions-laravel-go/redact"
	"github.com/saidey/decisions-laravel-go/wire"
)

// StackError supplies the original frames for an error.
type StackError interface {
	error
	Frames() []runtime.Frame
}

// WithModulePrefix sets the function path prefix used to identify application frames.
func WithModulePrefix(prefix string) Option { return func(c *Client) { c.modulePrefix = prefix } }

// WithSwallowedPanics makes Recover consume panics after recording them.
func WithSwallowedPanics() Option { return func(c *Client) { c.swallowPanic = true } }

// CaptureError records the outer error and its stack, or the capture-site stack.
func (c *Client) CaptureError(ctx context.Context, err error) {
	if err == nil || !c.cfg.Enabled || c.IgnoreError(err) {
		return
	}
	var frames []runtime.Frame
	var se StackError
	var pcsErr interface{ StackTrace() []uintptr }
	if errors.As(err, &se) {
		frames = se.Frames()
	} else if errors.As(err, &pcsErr) {
		frames = expandFrames(pcsErr.StackTrace())
	} else {
		pcs := make([]uintptr, 64)
		n := runtime.Callers(2, pcs)
		frames = expandFrames(pcs[:n])
	}
	if len(frames) > 30 {
		frames = frames[:30]
	}
	prefix := c.modulePrefix
	if prefix == "" {
		if info, ok := debug.ReadBuildInfo(); ok {
			prefix = info.Main.Path
		}
	}
	event := map[string]any{"t": wire.TypeException, "class": fmt.Sprintf("%T", err), "message": err.Error(), "trace_frames": make([]map[string]any, 0, len(frames)), "handled": false, "user": nil, "file": "", "line": 0}
	if u, ok := ctx.Value(userKey).(userIdentity); ok {
		event["user"] = u.id
		if c.cfg.UserDetails {
			event["user_name"] = u.name
			event["user_email"] = u.email
		}
	}
	out := make([]map[string]any, 0, len(frames))
	for _, f := range frames {
		inApp := prefix != "" && (strings.HasPrefix(f.Function, prefix+"/") || strings.HasPrefix(f.Function, prefix+"."))
		frame := map[string]any{"file": f.File, "line": f.Line, "function": f.Function, "in_app": inApp}
		if c.cfg.Capture.Source {
			if source := sourceLines(f.File, f.Line); source != nil {
				frame["source"] = source
			}
		}
		out = append(out, frame)
	}
	if len(frames) > 0 {
		event["file"] = frames[0].File
		event["line"] = frames[0].Line
	}
	event["trace_frames"] = out
	c.Record(ctx, event)
}
func expandFrames(pcs []uintptr) []runtime.Frame {
	iter := runtime.CallersFrames(pcs)
	var out []runtime.Frame
	for len(out) < 30 {
		f, more := iter.Next()
		if f.PC != 0 {
			out = append(out, f)
		}
		if !more {
			break
		}
	}
	return out
}
func sourceLines(path string, line int) map[string]string {
	if line < 1 {
		return nil
	}
	// Symlinks and non-regular files are never read.
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1024*1024 {
		return nil
	}
	f, err := openSource(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1024*1024 {
		return nil
	}
	scan := bufio.NewScanner(io.LimitReader(f, 1024*1024))
	scan.Buffer(make([]byte, 4096), 1024*1024)
	out := map[string]string{}
	for n := 1; n <= line+5 && scan.Scan(); n++ {
		if n >= line-5 {
			s := (redact.Scrub{}).Scrub(scan.Text())
			if len(s) > 8192 {
				s = s[:8192]
				for !utf8.ValidString(s) {
					s = s[:len(s)-1]
				}
			}
			out[strconv.Itoa(n)] = s
		}
	}
	if scan.Err() != nil || len(out) == 0 {
		return nil
	}
	return out
}

// Recover records a panic in a deferred call and re-panics unless WithSwallowedPanics is set.
func Recover(ctx context.Context, c *Client) {
	if v := recover(); v != nil {
		err, ok := v.(error)
		if !ok {
			err = fmt.Errorf("%v", v)
		}
		c.CaptureError(ctx, err)
		if !c.swallowPanic {
			panic(v)
		}
	}
}
