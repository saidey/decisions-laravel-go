package decisions

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/saidey/decisions-laravel-go/redact"
)

type recordingTransport struct {
	client     *Client
	next       http.RoundTripper
	ingestHost string
}

// NewTransport wraps next to capture outgoing HTTP timing without headers or bodies.
// Requests to the configured ingest host are excluded.
func NewTransport(c *Client, next http.RoundTripper) http.RoundTripper {
	if next == nil {
		next = http.DefaultTransport
	}
	u, _ := url.Parse(c.cfg.URL)
	host := ""
	if u != nil {
		host = u.Hostname()
	}
	return &recordingTransport{client: c, next: next, ingestHost: host}
}

func (t *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.ingestHost != "" && strings.EqualFold(req.URL.Hostname(), t.ingestHost) {
		return t.next.RoundTrip(req)
	}
	start := time.Now()
	resp, err := t.next.RoundTrip(req)
	status := 0
	if err == nil && resp != nil {
		status = resp.StatusCode
	}
	event := map[string]any{"t": "http", "method": req.Method, "url": redact.URL(req.URL.String(), true), "host": req.URL.Hostname(), "status": status, "ms": float64(time.Since(start)) / float64(time.Millisecond)}
	addTiming(event, req.Context(), start)
	t.client.Record(req.Context(), event)
	return resp, err
}
