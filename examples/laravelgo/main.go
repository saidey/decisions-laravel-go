// Command laravelgo demonstrates offline adapter wiring.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	decisions "github.com/saidey/decisions-laravel-go"
	adapter "github.com/saidey/decisions-laravel-go/laravel"
	"github.com/saidey/decisions-laravel-go/transport"
	"go.laravel.com/cache"
	"go.laravel.com/event"
	"go.laravel.com/schedule"
)

func main() {
	cfg := decisions.ConfigFromEnv()
	cfg.Token, cfg.Enabled = "YOUR_PROJECT_TOKEN", true
	client, err := decisions.New(cfg, decisions.WithTransport(transport.NewFake()))
	if err != nil {
		panic(err)
	}
	defer client.Close(context.Background())
	ctx := context.Background()
	// Register these with the corresponding framework components in your app.
	_ = adapter.Middleware(client)
	_ = adapter.QueryListener(client, nil)
	_ = adapter.JobEvents(client)     // queue.Config.Events
	_ = adapter.JobMiddleware(client) // each job's Middleware method
	_ = adapter.WrapCacheStore(client, cache.NewMemoryStore(), "memory")
	s := schedule.New(schedule.Config{Events: event.New(adapter.TaskEvents(client))})
	s.Call("cleanup", func(context.Context) error { return nil }).Hourly()
	adapter.ScheduleInventory(ctx, client, s)
	command := adapter.WrapCommand(client, "cleanup", func(context.Context) int { return 0 })
	command(ctx)
	delivery := adapter.WrapNotificationDelivery(client, "SyntheticNotification", "mail", func(context.Context) error { return nil })
	_ = delivery(ctx)
	_ = slog.New(decisions.NewSlogHandler(client, slog.NewTextHandler(io.Discard, nil)))
	_ = decisions.NewTransport(client, http.DefaultTransport) // install on an outgoing http.Client
	if err := client.Flush(ctx); err != nil {
		panic(err)
	}
	fmt.Println("synthetic adapters configured")
}
