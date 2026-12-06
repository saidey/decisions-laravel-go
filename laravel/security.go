package laravel

import (
	"context"

	decisions "github.com/saidey/decisions-laravel-go"
	"go.laravel.com/event"
	"go.laravel.com/model"
)

// SecurityModel describes how to identify a watched model without exposing attribute values.
// Attributes returns the stored attribute names for created and deleted events.
type SecurityModel[T any] struct {
	// Class must match an entry in Security.WatchedModels.
	Class string
	// Key returns the model's primary key.
	Key func(T) any
	// Attributes returns names, never values.
	Attributes func(T) []string
	// Actor returns the current actor identifier, or an empty string.
	Actor func(context.Context) string
}

// SecurityModelListeners returns transaction-aware listeners for a watched model.
// Register the returned listeners with the application's event dispatcher.
func SecurityModelListeners[T any](c *decisions.Client, spec SecurityModel[T]) []event.Listener {
	record := func(ctx context.Context, m T, action string, changed []string) {
		var key any
		var actor string
		if spec.Key != nil {
			key = spec.Key(m)
		}
		if spec.Actor != nil {
			actor = spec.Actor(ctx)
		}
		decisions.RecordWatchedModel(ctx, c, spec.Class, key, actor, action, changed)
	}
	names := func(m T) []string {
		if spec.Attributes == nil {
			return nil
		}
		return spec.Attributes(m)
	}
	return []event.Listener{
		event.Listen(func(ctx context.Context, e model.Created[T]) error {
			record(ctx, e.Model, "created", names(e.Model))
			return nil
		}),
		event.Listen(func(ctx context.Context, e model.Updated[T]) error {
			changed := make([]string, 0, len(e.Changes))
			for _, change := range e.Changes {
				changed = append(changed, change.Column)
			}
			record(ctx, e.Model, "updated", changed)
			return nil
		}),
		event.Listen(func(ctx context.Context, e model.Deleted[T]) error {
			record(ctx, e.Model, "deleted", names(e.Model))
			return nil
		}),
	}
}
