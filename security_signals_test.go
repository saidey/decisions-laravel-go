package decisions

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/saidey/decisions-laravel-go/transport"
)

func TestSecuritySignals(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "off", true: "on"}[enabled], func(t *testing.T) {
			cfg := testConfig()
			cfg.Security.Capture = enabled
			f := transport.NewFake()
			c, err := New(cfg, WithTransport(f))
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			info := SecurityContext{IP: "192.0.2.1", UserAgent: "agent", User: "42"}
			key := "account:person@example.test"
			for _, status := range []int{401, 403, 419, 429, 404} {
				RecordSecurityRequest(ctx, c, SecurityRequest{SecurityContext: info, Status: status, Path: "/.ENV/xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", ThrottleKey: &key})
			}
			RecordSecurityRequest(ctx, c, SecurityRequest{Status: 404, Path: "/ordinary"})
			RecordPasswordReset(ctx, c, info)
			RecordVerified(ctx, c, info)
			RecordTwoFactorEnabled(ctx, c, info)
			RecordTwoFactorDisabled(ctx, c, info)
			token := TokenMetadata{TokenableID: 42, TokenableType: "User", Name: "CLI person@example.test", Abilities: []string{"read"}}
			RecordTokenCreated(ctx, c, info, token)
			RecordTokenDeleted(ctx, c, info, token)
			sensor := new(SecuritySensor)
			p := Posture{Debug: false, Environment: "test", SessionSecure: true, HTTPSForced: true}
			sensor.RecordPosture(ctx, c, p, info)
			sensor.RecordPosture(ctx, c, p, info)
			if err := c.Close(ctx); err != nil {
				t.Fatal(err)
			}
			batches := f.Batches()
			n := 0
			for _, b := range batches {
				n += len(b.Records)
			}
			if !enabled {
				if n != 0 {
					t.Fatalf("got %d events", n)
				}
				return
			}
			if n != 12 {
				t.Fatalf("got %d events", n)
			}
			raw, _ := json.Marshal(batches)
			text := string(raw)
			mac := hmac.New(sha256.New, []byte(cfg.Token))
			mac.Write([]byte(key))
			if !strings.Contains(text, hex.EncodeToString(mac.Sum(nil))) {
				t.Fatal("missing throttle key HMAC")
			}
			for _, v := range []string{key, "person@example.test"} {
				if strings.Contains(text, v) {
					t.Fatalf("unredacted: %s", text)
				}
			}
			for _, v := range []string{"forbidden", "csrf", "rate_limited", "unauthenticated", "probe", "password_reset", "verified", "two_factor_enabled", "two_factor_disabled", "token_created", "token_deleted", "posture", "192.0.2.1"} {
				if !strings.Contains(text, v) {
					t.Fatalf("missing %s: %s", v, text)
				}
			}
		})
	}
}
func TestSecurityProbe(t *testing.T) {
	for _, p := range defaultSecurityProbes {
		if !SecurityProbe("/prefix"+strings.ToUpper(p), nil) {
			t.Fatal(p)
		}
	}
	if SecurityProbe("/ordinary", nil) || SecurityProbe("/.git", []string{}) || !SecurityProbe("/CUSTOM", []string{"/custom"}) {
		t.Fatal("probe matching")
	}
}
func TestPostureInterval(t *testing.T) {
	now := time.Unix(10000, 0)
	cfg := testConfig()
	cfg.Security.Capture = true
	f := transport.NewFake()
	c, _ := New(cfg, WithTransport(f), WithClock(func() time.Time { return now }))
	s := new(SecuritySensor)
	s.RecordPosture(context.Background(), c, Posture{}, SecurityContext{})
	now = now.Add(time.Hour - time.Second)
	s.RecordPosture(context.Background(), c, Posture{}, SecurityContext{})
	now = now.Add(time.Second)
	s.RecordPosture(context.Background(), c, Posture{}, SecurityContext{})
	c.Close(context.Background())
	n := 0
	for _, b := range f.Batches() {
		n += len(b.Records)
	}
	if n != 2 {
		t.Fatalf("got %d", n)
	}
}
