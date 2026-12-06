// Command nethttp demonstrates offline, synthetic instrumentation.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	decisions "github.com/saidey/decisions-laravel-go"
	"github.com/saidey/decisions-laravel-go/transport"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip invokes the synthetic transport function.
func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func main() {
	cfg := decisions.ConfigFromEnv()
	cfg.Token, cfg.Enabled = "YOUR_PROJECT_TOKEN", true
	fake := transport.NewFake()
	client, err := decisions.New(cfg, decisions.WithTransport(fake))
	if err != nil {
		panic(err)
	}
	defer client.Close(context.Background())
	ctx, _ := decisions.WithTrace(context.Background())
	logger := slog.New(decisions.NewSlogHandler(client, slog.NewTextHandler(io.Discard, nil)))
	logger.InfoContext(ctx, "synthetic request")
	client.Record(ctx, map[string]any{"t": "log", "level": "info", "message": "manual event"})
	httpClient := &http.Client{Transport: decisions.NewTransport(client, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	}))}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/items", nil)
	if err != nil {
		panic(err)
	}
	resp, err := httpClient.Transport.RoundTrip(req)
	if err != nil {
		panic(err)
	}
	resp.Body.Close()
	if err := client.Flush(ctx); err != nil {
		panic(err)
	}
	fmt.Println("synthetic events recorded")
}
