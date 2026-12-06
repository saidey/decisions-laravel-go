package decisions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/saidey/decisions-laravel-go/redact"
	"github.com/saidey/decisions-laravel-go/transport"
	"github.com/saidey/decisions-laravel-go/wire"
)

// Option configures a client dependency.
type Option func(*Client)

// WithTransport sets the delivery transport.
func WithTransport(t transport.Transport) Option { return func(c *Client) { c.transport = t } }

// WithRedactor sets the record redactor.
func WithRedactor(r *redact.Redactor) Option { return func(c *Client) { c.redactor = r } }

// WithClock sets the event clock.
func WithClock(clock func() time.Time) Option { return func(c *Client) { c.clock = clock } }

// WithIgnoredErrors registers sentinel errors suppressed by CaptureError.
func WithIgnoredErrors(errs ...error) Option {
	return func(c *Client) { c.ignoredErrors = append(c.ignoredErrors, errs...) }
}

// WithRandSource sets the sampling source; the client serializes access to it.
func WithRandSource(src rand.Source) Option { return func(c *Client) { c.rng = rand.New(src) } }

// Client captures and asynchronously exports monitoring records.
type Client struct {
	cfg           Config
	transport     transport.Transport
	redactor      *redact.Redactor
	clock         func() time.Time
	rng           *rand.Rand
	ignoredErrors []error
	modulePrefix  string
	swallowPanic  bool
	securitySeen  securityCommandStore
	mu            sync.Mutex
	records       []json.RawMessage
	bytes         int
	closed        bool
	wake          chan struct{}
	stop          chan struct{}
	done          chan struct{}
	gate          chan struct{}
	dropped       atomic.Uint64
}

// New validates configuration and starts the bounded asynchronous exporter.
func New(cfg Config, opts ...Option) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, clock: time.Now, rng: rand.New(rand.NewSource(time.Now().UnixNano()))}
	for _, opt := range opts {
		opt(c)
	}
	if !cfg.Enabled {
		return c, nil
	}
	if cfg.BufferSize <= 0 || cfg.FlushInterval <= 0 || cfg.Timeout <= 0 {
		return nil, errors.New("buffer size, flush interval and timeout must be positive")
	}
	if c.clock == nil || c.rng == nil {
		return nil, errors.New("invalid client option")
	}
	if c.redactor == nil {
		c.redactor = redact.New(redact.Options{CapturePayloads: cfg.Capture.Payloads, CaptureBindings: cfg.Capture.Bindings, CaptureSource: cfg.Capture.Source, CaptureUserDetails: cfg.UserDetails, CaptureSecurity: cfg.Security.Capture, ScrubValues: true, Scrubber: redact.Scrub{}})
	}
	if c.transport == nil {
		var err error
		c.transport, err = transport.NewHTTP(cfg.URL, cfg.Token, transport.WithTimeout(cfg.Timeout))
		if err != nil {
			return nil, errors.New("invalid transport configuration")
		}
	}
	c.wake = make(chan struct{}, 1)
	c.stop = make(chan struct{})
	c.done = make(chan struct{})
	c.gate = make(chan struct{}, 1)
	c.gate <- struct{}{}
	go c.exporter()
	return c, nil
}

// Record captures a wire event struct or map[string]any without waiting for delivery.
// Values are bounded and normalized without invoking custom marshalers.
func (c *Client) Record(ctx context.Context, event any) {
	if !c.cfg.Enabled {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		c.dropped.Add(1)
		return
	}
	c.mu.Unlock()
	if failed, _ := ctx.Value(traceFailureKey).(bool); failed {
		c.dropped.Add(1)
		return
	}
	if ignoredTrace(ctx) {
		return
	}
	m, ok := privacyWalk(event)
	if !ok || m == nil {
		c.dropped.Add(1)
		return
	}
	typ, _ := m["t"].(string)
	c.mu.Lock()
	rate, ok := c.cfg.Sample[typ]
	if !ok {
		rate, ok = c.cfg.Sample["default"]
		if !ok {
			rate = 1
		}
	}
	sampled := rate >= 1 || (rate > 0 && c.rng.Float64() < rate)
	c.mu.Unlock()
	if !sampled {
		return
	}
	now := float64(c.clock().UnixNano()) / 1e9
	if !hasTimestamp(m["at"]) {
		m["at"] = now
	}
	if typ == wire.TypeSecurity {
		if !hasTimestamp(m["ts"]) {
			m["ts"] = now
		}
	}
	if typ == wire.TypeSchedule {
		delete(m, "trace")
	} else if trace := TraceFrom(ctx); trace != "" {
		m["trace"] = trace
	}
	c.applyPrivacy(m, typ)
	encoded, ok := c.redactor.Record(m)
	if !ok {
		c.dropped.Add(1)
		return
	}
	c.mu.Lock()
	if c.closed || len(c.records) >= c.cfg.BufferSize {
		c.mu.Unlock()
		c.dropped.Add(1)
		return
	}
	c.records = append(c.records, encoded)
	c.bytes += len(encoded) + 1
	full := len(c.records) >= c.cfg.BufferSize || c.bytes >= wire.MaxBatchBytes-16384
	c.mu.Unlock()
	if full {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	}
}

// hasTimestamp recognizes the numeric values produced by privacyWalk.
func hasTimestamp(v any) bool {
	switch n := v.(type) {
	case int64:
		return n != 0
	case uint64:
		return n != 0
	case float64:
		return n != 0
	case json.Number:
		f, err := n.Float64()
		return err == nil && f != 0
	}
	return false
}

func (c *Client) exporter() {
	defer close(c.done)
	ticker := time.NewTicker(c.cfg.FlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.flushBackground()
		case <-c.wake:
			c.flushBackground()
		case <-c.stop:
			return
		}
	}
}
func (c *Client) flushBackground() {
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.Timeout)
	defer cancel()
	_ = c.Flush(ctx)
}

// Flush delivers the records queued before it acquires the exporter, bounded by ctx.
func (c *Client) Flush(ctx context.Context) error {
	if !c.cfg.Enabled {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.gate:
	}
	defer func() { c.gate <- struct{}{} }()
	c.mu.Lock()
	records := c.records
	c.records = nil
	c.bytes = 0
	c.mu.Unlock()
	var first error
	for len(records) > 0 {
		if err := ctx.Err(); err != nil {
			c.dropped.Add(uint64(len(records)))
			if first == nil {
				first = err
			}
			break
		}
		b := wire.Batch{V: 1, Environment: c.cfg.Environment, Server: c.cfg.Server, Records: make([]json.RawMessage, 0)}
		if c.cfg.Deploy != "" {
			d := c.cfg.Deploy
			b.Deploy = &d
		}
		base, _ := json.Marshal(b)
		size := len(base)
		for len(records) > 0 && len(b.Records) < wire.MaxRecords {
			extra := len(records[0])
			if len(b.Records) > 0 {
				extra++
			}
			if size+extra > wire.MaxBatchBytes {
				break
			}
			b.Records = append(b.Records, records[0])
			records = records[1:]
			size += extra
		}
		if len(b.Records) == 0 {
			c.dropped.Add(1)
			records = records[1:]
			continue
		}
		sendCtx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
		result, err := c.transport.Send(withClientContext(sendCtx), b)
		cancel()
		if err != nil {
			c.dropped.Add(uint64(len(b.Records)))
			if first == nil {
				first = errors.New("delivery failed")
			}
		} else if result.Dropped > 0 {
			c.dropped.Add(uint64(result.Dropped))
		}
	}
	return first
}

// Close stops accepting records and performs a final flush. It is safe to call again.
func (c *Client) Close(ctx context.Context) error {
	if !c.cfg.Enabled {
		return nil
	}
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.stop)
	}
	c.mu.Unlock()
	select {
	case <-c.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return c.Flush(ctx)
}

// Dropped returns the number of discarded records.
func (c *Client) Dropped() uint64 { return c.dropped.Load() }
func match(patterns []string, value string, trim bool) bool {
	if trim {
		value = strings.TrimLeft(value, "/")
	}
	for _, p := range patterns {
		if trim {
			p = strings.TrimLeft(p, "/")
		} // PHP wildcards also span slashes.
		parts := strings.Split(p, "*")
		if len(parts) == 1 {
			if p == value {
				return true
			}
			continue
		}
		pos := 0
		matched := true
		for i, part := range parts {
			if part == "" {
				continue
			}
			n := strings.Index(value[pos:], part)
			if n < 0 || (i == 0 && n != 0) {
				matched = false
				break
			}
			pos += n + len(part)
			if i == len(parts)-1 && pos != len(value) {
				matched = false
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// IgnorePath reports whether a path is ignored.
func (c *Client) IgnorePath(s string) bool { return match(c.cfg.IgnorePaths, s, true) }

// IgnoreCommand reports whether a command is ignored.
func (c *Client) IgnoreCommand(s string) bool { return match(c.cfg.IgnoreCommands, s, false) }

// IgnoreJob reports whether a job is ignored.
func (c *Client) IgnoreJob(s string) bool { return match(c.cfg.IgnoreJobs, s, false) }

// IgnoreError reports whether an error is ignored.
func (c *Client) IgnoreError(err error) bool {
	if err == nil {
		return false
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		if match(c.cfg.IgnoreErrors, fmt.Sprintf("%T", e), false) {
			return true
		}
	}
	for _, target := range c.ignoredErrors {
		if target != nil && errors.Is(err, target) {
			return true
		}
	}
	return false
}

// RequestCaptureConfig returns the request capture settings as an independent snapshot.
func (c *Client) RequestCaptureConfig() (CaptureConfig, SecurityConfig, bool) {
	capture := c.cfg.Capture
	capture.PayloadExcept = append([]string(nil), capture.PayloadExcept...)
	security := c.cfg.Security
	security.WatchedModels = append([]string(nil), security.WatchedModels...)
	return capture, security, c.cfg.UserDetails
}

// String returns a credential-free representation.
func (c *Client) String() string { return "Client{[REDACTED]}" }

// GoString returns a credential-free representation.
func (c *Client) GoString() string { return c.String() }
