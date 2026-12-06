// Package transport sends monitoring batches and security messages.
package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/saidey/decisions-laravel-go/wire"
)

// Version is the client protocol version.
const Version = "0.1.0"

// Transport sends a batch without retrying.
type Transport interface {
	Send(context.Context, wire.Batch) (wire.Result, error)
}

// ErrBatchTooLarge indicates that a batch must be split before sending.
type ErrBatchTooLarge struct {
	// Records is the number of records in the batch.
	Records int
	// Bytes is the encoded batch size in bytes.
	Bytes int
}

// Error describes the oversized batch.
func (e *ErrBatchTooLarge) Error() string {
	return fmt.Sprintf("batch too large: %d records, %d bytes", e.Records, e.Bytes)
}

// StatusError reports an unsuccessful HTTP status without exposing response data.
type StatusError struct {
	// Code is the HTTP status code.
	Code int
}

// Error describes the HTTP status.
func (e *StatusError) Error() string { return fmt.Sprintf("transport: HTTP status %d", e.Code) }

// Option configures an HTTP transport.
type Option func(*HTTP)

// WithTimeout sets the total timeout for each request.
func WithTimeout(d time.Duration) Option { return func(h *HTTP) { h.client.Timeout = d } }

// HTTP is a reusable HTTP transport.
type HTTP struct {
	base   string
	token  string
	client *http.Client
}

// String returns a credential-free representation.
func (h *HTTP) String() string { return "HTTP{[REDACTED]}" }

// GoString returns a credential-free representation.
func (h *HTTP) GoString() string { return h.String() }

// ResponseTooLarge reports a decoded response exceeding its limit.
type ResponseTooLarge struct {
	// Limit is the maximum response size in bytes.
	Limit int64
}

// Error describes the exceeded response limit.
func (e *ResponseTooLarge) Error() string { return fmt.Sprintf("response exceeds %d bytes", e.Limit) }

func decodeResponse(r io.Reader, limit int64, v any) error {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > limit {
		return &ResponseTooLarge{Limit: limit}
	}
	return json.NewDecoder(bytes.NewReader(b)).Decode(v)
}

// NewHTTP constructs a transport. Plain HTTP is restricted to loopback hosts.
func NewHTTP(baseURL, token string, opts ...Option) (*HTTP, error) {
	u, err := url.Parse(baseURL)
	if err != nil || u == nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid base URL")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	loopback := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return nil, errors.New("base URL must use HTTPS unless loopback")
	}
	h := &HTTP{base: strings.TrimRight(u.String(), "/"), token: token, client: &http.Client{Timeout: time.Second, Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: time.Second, KeepAlive: 30 * time.Second}).DialContext}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	for _, opt := range opts {
		opt(h)
	}
	if h.client.Timeout <= 0 {
		return nil, errors.New("timeout must be positive")
	}
	return h, nil
}

func (h *HTTP) request(ctx context.Context, method, path string, body io.Reader, compressed bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, h.base+path, body)
	if err != nil {
		return nil, errors.New("invalid transport request")
	}
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "decisions-laravel-go/"+Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if compressed {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("transport request failed: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, &StatusError{Code: resp.StatusCode}
	}
	return resp, nil
}

// Send gzip-encodes and sends a batch, enforcing uncompressed limits first.
func (h *HTTP) Send(ctx context.Context, b wire.Batch) (wire.Result, error) {
	var result wire.Result
	if len(b.Records) > wire.MaxRecords {
		return result, &ErrBatchTooLarge{Records: len(b.Records)}
	}
	data, err := json.Marshal(b)
	if err != nil {
		return result, err
	}
	if len(data) > wire.MaxBatchBytes {
		return result, &ErrBatchTooLarge{Records: len(b.Records), Bytes: len(data)}
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err = gz.Write(data); err != nil {
		return result, err
	}
	if err = gz.Close(); err != nil {
		return result, err
	}
	resp, err := h.request(ctx, http.MethodPost, "/ingest/v1", &buf, true)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	err = decodeResponse(resp.Body, 64*1024, &result)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return result, err
}

// FetchSecurity retrieves the security feed.
func (h *HTTP) FetchSecurity(ctx context.Context) (wire.Feed, error) {
	var feed wire.Feed
	resp, err := h.request(ctx, http.MethodGet, "/ingest/v1/security", nil, false)
	if err != nil {
		return feed, err
	}
	defer resp.Body.Close()
	err = decodeResponse(resp.Body, 1024*1024, &feed)
	return feed, err
}

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Ack validates and sends a command acknowledgement.
func (h *HTTP) Ack(ctx context.Context, id string, a wire.Ack) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if !uuidPattern.MatchString(id) {
		return errors.New("invalid command UUID")
	}
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	resp, err := h.request(ctx, http.MethodPost, "/ingest/v1/security/commands/"+url.PathEscape(id), bytes.NewReader(data), false)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// FakeResponse is one programmed Send outcome.
type FakeResponse struct {
	// Result is the programmed ingest result.
	Result wire.Result
	// Err is the programmed transport error.
	Err error
}

// Fake records independent snapshots of batches and returns programmed outcomes in order.
type Fake struct {
	mu        sync.Mutex
	batches   []wire.Batch
	responses []FakeResponse
}

// NewFake constructs a fake with outcomes consumed in order.
func NewFake(responses ...FakeResponse) *Fake {
	return &Fake{responses: append([]FakeResponse(nil), responses...)}
}

// Send records a batch and returns the next outcome, or zero values when exhausted.
func (f *Fake) Send(_ context.Context, b wire.Batch) (wire.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batches = append(f.batches, cloneBatch(b))
	if len(f.responses) == 0 {
		return wire.Result{}, nil
	}
	r := f.responses[0]
	f.responses = f.responses[1:]
	return r.Result, r.Err
}

// Batches returns snapshots of all recorded batches.
func (f *Fake) Batches() []wire.Batch {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]wire.Batch, len(f.batches))
	for i, b := range f.batches {
		out[i] = cloneBatch(b)
	}
	return out
}
func cloneBatch(b wire.Batch) wire.Batch {
	if b.Deploy != nil {
		d := *b.Deploy
		b.Deploy = &d
	}
	if b.Records != nil {
		records := make([]json.RawMessage, len(b.Records))
		for i, r := range b.Records {
			records[i] = append(json.RawMessage(nil), r...)
		}
		b.Records = records
	}
	return b
}
