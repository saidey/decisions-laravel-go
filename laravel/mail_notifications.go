package laravel

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	decisions "github.com/saidey/decisions-laravel-go"
	"go.laravel.com/mail"
)

type recordingMailTransport struct {
	client    *decisions.Client
	transport mail.Transport
}

// WrapMailTransport records successful deliveries through transport. Register it
// for each mailer, including the worker's mailer. It cannot observe rendering
// or queueing failures, and queueing itself is not a sent event. A transport
// implementing mail.QueueRecorder retains that capability.
func WrapMailTransport(c *decisions.Client, transport mail.Transport) mail.Transport {
	wrapped := &recordingMailTransport{client: c, transport: transport}
	if queue, ok := transport.(mail.QueueRecorder); ok {
		return &recordingQueuedMailTransport{recordingMailTransport: wrapped, queue: queue}
	}
	return wrapped
}

// Send forwards delivery and records its outcome.
func (t *recordingMailTransport) Send(ctx context.Context, email *mail.Email) error {
	start := time.Now()
	ctx, captured := deliveryContext(ctx)
	err := t.transport.Send(ctx, email)
	if err != nil {
		captureDeliveryError(ctx, t.client, captured, err)
		return err
	}
	name := email.MailableName
	if name == "" {
		name = fmt.Sprintf("%T", email)
	}
	recordDelivery(ctx, t.client, start, map[string]any{"t": "mail", "ms": 0.0, "class": name, "to_count": len(email.To)})
	return nil
}

type recordingQueuedMailTransport struct {
	*recordingMailTransport
	queue mail.QueueRecorder
}

// RecordQueued forwards queue recording to the underlying transport.
func (t *recordingQueuedMailTransport) RecordQueued(ctx context.Context, email mail.QueuedEmail) error {
	return t.queue.RecordQueued(ctx, email)
}

// WrapNotificationDelivery instruments one actual channel delivery. The Go
// framework exposes no global notification-sent hook or notification identity
// to a channel, so callers must supply the notification and channel at the
// delivery boundary. Queue submission is not a delivery; queued workers must
// invoke this wrapper when they deliver. Calls bypassing it are not observed.
func WrapNotificationDelivery(c *decisions.Client, notification any, channel string, send func(context.Context) error) func(context.Context) error {
	return func(ctx context.Context) error {
		start := time.Now()
		ctx, captured := deliveryContext(ctx)
		err := send(ctx)
		if err != nil {
			captureDeliveryError(ctx, c, captured, err)
			return err
		}
		recordDelivery(ctx, c, start, map[string]any{"t": "notification", "ms": 0.0, "class": fmt.Sprintf("%T", notification), "channel": channel})
		return nil
	}
}

func recordDelivery(ctx context.Context, c *decisions.Client, start time.Time, event map[string]any) {
	if traceStart, ok := decisions.TraceStartFrom(ctx); ok {
		event["offset_ms"] = float64(start.Sub(traceStart)) / float64(time.Millisecond)
	}
	if phase, ok := decisions.PhaseIDFrom(ctx); ok {
		event["phase_id"] = phase
	}
	c.Record(ctx, event)
}

type deliveryCaptureKey struct{}

func deliveryContext(ctx context.Context) (context.Context, *atomic.Bool) {
	if state, ok := ctx.Value(deliveryCaptureKey{}).(*atomic.Bool); ok {
		return ctx, state
	}
	state := new(atomic.Bool)
	return context.WithValue(ctx, deliveryCaptureKey{}, state), state
}

func captureDeliveryError(ctx context.Context, c *decisions.Client, captured *atomic.Bool, err error) {
	if captured.CompareAndSwap(false, true) {
		c.CaptureError(ctx, err)
	}
}
