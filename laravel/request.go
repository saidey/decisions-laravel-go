// Package laravel integrates the client with the Laravel Go framework.
package laravel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	decisions "github.com/saidey/decisions-laravel-go"
	"github.com/saidey/decisions-laravel-go/redact"
	"go.laravel.com/web"
)

// RequestOption configures request capture.
type RequestOption func(*requestOptions)
type requestOptions struct {
	user func(context.Context) (string, string, bool)
}

// WithUser provides the current user's ID and optionally their name.
func WithUser(fn func(context.Context) (id, name string, ok bool)) RequestOption {
	return func(o *requestOptions) { o.user = fn }
}

// Middleware records the response known when Next returns. The framework recovers
// handler panics as 500 responses, which are recorded without re-panicking.
// Stream body time is excluded. Only the wrapper's action phase is measured;
// bootstrap, render, send and terminate phases are unavailable in v0.1.1.
func Middleware(c *decisions.Client, opts ...RequestOption) web.Middleware {
	var o requestOptions
	for _, opt := range opts {
		opt(&o)
	}
	capture, security, details := c.RequestCaptureConfig()
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		ctx, _ := decisions.WithTrace(r.Context())
		ctx = c.WithPath(ctx, r.URL.Path)
		r = r.WithContext(ctx)
		if c.IgnorePath(r.URL.Path) {
			return next(r)
		}
		started := time.Now()
		var payload any
		if capture.Payloads && !r.Is(capture.PayloadExcept...) {
			payload = readPayload(r)
		}
		if o.user != nil {
			if id, name, ok := o.user(ctx); ok {
				ctx = decisions.WithUser(ctx, id, name, "")
			}
		}
		ctx, end := decisions.WithPhase(ctx, "action")
		r = r.WithContext(ctx)
		res := next(r)
		end()
		elapsed := float64(time.Since(started)) / float64(time.Millisecond)
		path := r.URL.EscapedPath()
		route := r.Route().URI
		if route == "" {
			route = redact.URL(path, false)
		} else {
			path = route
		}
		status := res.Status
		if status == 0 {
			status = 200
		}
		event := map[string]any{"t": "request", "method": r.Method, "route": route, "path": path, "status": status, "ms": elapsed, "started_at": float64(started.UnixNano()) / 1e9, "phases": decisions.PhasesFrom(ctx), "user": nil}
		if payload != nil {
			event["payload"] = payload
		}
		if o.user != nil {
			if id, name, ok := o.user(ctx); ok {
				event["user"] = id
				if details {
					event["user_name"] = name
				}
			}
		}
		if security.Capture {
			ip := r.IP()
			for _, h := range strings.Split(security.IPHeader, ",") {
				v := strings.TrimSpace(strings.Split(r.Header.Get(strings.TrimSpace(h)), ",")[0])
				if _, err := netip.ParseAddr(v); err == nil {
					ip = v
					break
				}
			}
			event["ip"] = (redact.Scrub{}).Scrub(ip)
			ua := (redact.Scrub{}).Scrub(r.UserAgent())
			if len(ua) > 255 {
				ua = ua[:255]
				for !utf8.ValidString(ua) {
					ua = ua[:len(ua)-1]
				}
			}
			event["ua"] = ua
		}
		c.Record(ctx, event)
		return res
	})
}

// readPayload reads at most 32 KiB and always restores the original body.
func readPayload(r *web.Request) any {
	query := formValues(r.URL.Query())
	body := readBodyPayload(r)
	if m, ok := body.(map[string]any); ok {
		for k, v := range m {
			query[k] = v
		}
	} else if body != nil {
		return body
	}
	if len(query) == 0 {
		return nil
	}
	return query
}

func readBodyPayload(r *web.Request) any {
	if r.Body == nil {
		return nil
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return nil
	}
	if media != "application/json" && media != "application/x-www-form-urlencoded" && media != "multipart/form-data" {
		return nil
	}
	const capBytes = 32 * 1024
	original := r.Body
	data, err := io.ReadAll(io.LimitReader(original, capBytes+1))
	r.Body = &restoredBody{Reader: io.MultiReader(bytes.NewReader(data), original), Closer: original}
	if err != nil || len(data) > capBytes {
		return nil
	}
	switch media {
	case "application/json":
		var v any
		if json.Unmarshal(data, &v) == nil {
			return v
		}
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(string(data))
		if err == nil {
			return formValues(values)
		}
	case "multipart/form-data":
		reader := multipart.NewReader(bytes.NewReader(data), params["boundary"])
		values := url.Values{}
		for {
			p, err := reader.NextPart()
			if err == io.EOF {
				return formValues(values)
			}
			if err != nil {
				return nil
			}
			if p.FileName() == "" && p.FormName() != "" {
				b, err := io.ReadAll(p)
				if err != nil {
					return nil
				}
				values.Add(p.FormName(), string(b))
			}
			p.Close()
		}
	}
	return nil
}

type restoredBody struct {
	io.Reader
	io.Closer
}

func formValues(values url.Values) map[string]any {
	out := make(map[string]any, len(values))
	for k, v := range values {
		if len(v) == 1 {
			out[k] = v[0]
		} else {
			out[k] = v
		}
	}
	return out
}
