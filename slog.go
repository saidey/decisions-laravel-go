package decisions

import (
	"context"
	"log/slog"
	"strings"

	"github.com/saidey/decisions-laravel-go/redact"
)

// SlogOption configures log capture.
type SlogOption func(*slogHandler)

// WithSlogLevel sets the minimum captured level (default info).
func WithSlogLevel(level slog.Level) SlogOption { return func(h *slogHandler) { h.level = level } }

// WithSlogChannel sets the default channel.
func WithSlogChannel(channel string) SlogOption { return func(h *slogHandler) { h.channel = channel } }

type slogEntry struct {
	groups []string
	attr   slog.Attr
}
type slogHandler struct {
	client  *Client
	next    slog.Handler
	level   slog.Level
	channel string
	groups  []string
	attrs   []slogEntry
}

// NewSlogHandler forwards records to next and captures eligible log events.
func NewSlogHandler(c *Client, next slog.Handler, opts ...SlogOption) slog.Handler {
	h := &slogHandler{client: c, next: next, level: slog.LevelInfo}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// Enabled reports whether forwarding or capture accepts the level.
func (h *slogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level) || (h.client.cfg.Enabled && ctx.Value(clientKey) != true && level >= h.level)
}

// Handle forwards and captures an eligible log record.
func (h *slogHandler) Handle(ctx context.Context, r slog.Record) error {
	var err error
	if h.next.Enabled(ctx, r.Level) {
		err = h.next.Handle(ctx, r.Clone())
	}
	if ctx.Value(clientKey) == true || !h.client.cfg.Enabled || r.Level < h.level {
		return err
	}
	attrs := make(map[string]any)
	channel := h.channel
	add := func(groups []string, a slog.Attr) { addSlogAttr(attrs, groups, a, &channel) }
	for _, e := range h.attrs {
		add(e.groups, e.attr)
	}
	r.Attrs(func(a slog.Attr) bool { add(h.groups, a); return true })
	// Apply log-specific value scrubbing before the client's configured redactor.
	safe := redact.New(redact.Options{CapturePayloads: true, CaptureBindings: true, CaptureSource: true, CaptureUserDetails: true, ScrubValues: true})
	event := map[string]any{"t": "log", "level": strings.ToLower(r.Level.String()), "channel": channel, "message": redact.Error(r.Message), "context": attrs}
	if value, ok := safe.Value(event); ok {
		h.client.Record(ctx, value)
	}
	return err
}
func addSlogAttr(dst map[string]any, groups []string, a slog.Attr, channel *string) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if len(groups) == 0 && a.Key == "logger" {
		*channel = a.Value.String()
	}
	target := dst
	for _, g := range groups {
		if g == "" {
			continue
		}
		m, ok := target[g].(map[string]any)
		if !ok {
			m = map[string]any{}
			target[g] = m
		}
		target = m
	}
	if a.Value.Kind() == slog.KindGroup {
		nested := groups
		if a.Key != "" {
			nested = append(append([]string(nil), groups...), a.Key)
		}
		for _, child := range a.Value.Group() {
			addSlogAttr(dst, nested, child, channel)
		}
		return
	}
	if a.Key == "" {
		return
	}
	switch a.Value.Kind() {
	case slog.KindAny:
		target[a.Key] = a.Value.Any()
	case slog.KindTime:
		target[a.Key] = a.Value.Time()
	case slog.KindDuration:
		target[a.Key] = a.Value.Duration().String()
	default:
		target[a.Key] = a.Value.Any()
	}
}

// WithAttrs returns a handler with additional attributes.
func (h *slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	n := *h
	n.next = h.next.WithAttrs(attrs)
	n.attrs = append([]slogEntry(nil), h.attrs...)
	for _, a := range attrs {
		n.attrs = append(n.attrs, slogEntry{append([]string(nil), h.groups...), a})
	}
	return &n
}

// WithGroup returns a handler with an additional group.
func (h *slogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	n := *h
	n.next = h.next.WithGroup(name)
	n.groups = append(append([]string(nil), h.groups...), name)
	return &n
}
