package laravel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	decisions "github.com/saidey/decisions-laravel-go"
	"go.laravel.com/config"
	"go.laravel.com/mail"
)

type testMailTransport struct {
	err          error
	sent, queued int
}

func (t *testMailTransport) Send(context.Context, *mail.Email) error { t.sent++; return t.err }
func (t *testMailTransport) RecordQueued(context.Context, mail.QueuedEmail) error {
	t.queued++
	return t.err
}

type testNotification struct{}

func TestDeliveryRecording(t *testing.T) {
	c, f := setup(t, nil)
	ctx, _ := decisions.WithTrace(context.Background())
	ctx, end := decisions.WithPhase(ctx, "delivery")
	defer end()
	base := &testMailTransport{}
	wrapped := WrapMailTransport(c, base)
	email := &mail.Email{MailableName: "test.Mailable", To: []mail.Address{{Email: "person@example.invalid"}}, Text: "private body sample"}
	q, ok := wrapped.(mail.QueueRecorder)
	if !ok {
		t.Fatal("queue recorder capability lost")
	}
	if err := q.RecordQueued(ctx, mail.QueuedEmail{Email: email}); err != nil {
		t.Fatal(err)
	}
	if err := wrapped.Send(ctx, email); err != nil {
		t.Fatal(err)
	}
	if err := WrapNotificationDelivery(c, testNotification{}, "mail", func(context.Context) error { return nil })(ctx); err != nil {
		t.Fatal(err)
	}
	events := records(t, c, f)
	if base.queued != 1 || base.sent != 1 || len(events) != 2 {
		t.Fatalf("sent=%d queued=%d events=%v", base.sent, base.queued, events)
	}
	for i, want := range []string{"mail", "notification"} {
		e := events[i]
		if e["t"] != want || e["ms"] != float64(0) || e["offset_ms"] == nil || e["phase_id"] == nil {
			t.Fatalf("event: %v", e)
		}
	}
	if events[0]["class"] != "test.Mailable" || events[0]["to_count"] != float64(1) || events[1]["channel"] != "mail" || events[1]["class"] != "laravel.testNotification" {
		t.Fatal(events)
	}
	data, err := json.Marshal(f.Batches())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"person@example.invalid", "private body sample"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("recorded private content %q", secret)
		}
	}
}

func TestDeliveryFailureCapturedOnce(t *testing.T) {
	c, f := setup(t, nil)
	failure := errors.New("synthetic failure")
	wrapped := WrapMailTransport(c, &testMailTransport{err: failure})
	send := WrapNotificationDelivery(c, testNotification{}, "mail", func(ctx context.Context) error { return wrapped.Send(ctx, &mail.Email{}) })
	if !errors.Is(send(context.Background()), failure) {
		t.Fatal("failure not returned")
	}
	events := records(t, c, f)
	if len(events) != 1 || events[0]["t"] != "exception" {
		t.Fatal(events)
	}
}

func TestQueuedNotificationDelivery(t *testing.T) {
	c, f := setup(t, nil)
	// Queue submission does not call the delivery wrapper; the worker does.
	delivery := WrapNotificationDelivery(c, testNotification{}, "sms", func(context.Context) error { return nil })
	if len(records(t, c, f)) != 0 {
		t.Fatal("queue submission recorded as sent")
	}
	if err := delivery(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := records(t, c, f)
	if len(events) != 1 || events[0]["channel"] != "sms" {
		t.Fatal(events)
	}
}

func TestMailerQueueThenWorkerDelivery(t *testing.T) {
	c, f := setup(t, nil)
	base := &testMailTransport{}
	cfg := config.Default()
	cfg.Mail.Mailer = "test"
	cfg.Mail.FromAddress = "sender@example.invalid"
	m, err := mail.New(mail.Options{Config: cfg, Transports: map[string]mail.Transport{"test": WrapMailTransport(c, base)}})
	if err != nil {
		t.Fatal(err)
	}
	msg := mail.Message{To: []mail.Address{{Email: "person@example.invalid"}}, Text: "private body sample"}
	if err := m.Queue(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	if base.queued != 1 || len(records(t, c, f)) != 0 {
		t.Fatal("queue recorded as delivery")
	}
	if err := m.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}
	events := records(t, c, f)
	if len(events) != 1 || events[0]["t"] != "mail" {
		t.Fatal(events)
	}
	data, err := json.Marshal(f.Batches())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "person@example.invalid") || strings.Contains(string(data), "private body sample") {
		t.Fatal("private mail content recorded")
	}
}
