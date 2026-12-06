package laravel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	decisions "github.com/saidey/decisions-laravel-go"
	"go.laravel.com/event"
	"go.laravel.com/model"
)

type securityTestModel struct{ ID string }

func TestSecurityWatchedModel(t *testing.T) {
	c, f := setup(t, func(cfg *decisions.Config) {
		cfg.Security.Capture = true
		cfg.Security.WatchedModels = []string{"Account"}
	})
	dispatcher := event.New(SecurityModelListeners(c, SecurityModel[securityTestModel]{Class: "Account", Key: func(m securityTestModel) any { return m.ID }}))
	err := dispatcher.Dispatch(context.Background(), model.Updated[securityTestModel]{Model: securityTestModel{ID: "1"}, Changes: []model.Change{{Column: "email", Old: "old@example.test", New: "new@example.test"}}})
	if err != nil {
		t.Fatal(err)
	}
	events := records(t, c, f)
	b, _ := json.Marshal(events)
	if !strings.Contains(string(b), "email") || strings.Contains(string(b), "@example.test") {
		t.Fatal(string(b))
	}
}
