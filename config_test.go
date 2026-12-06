package decisions

import (
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

var configEnv = []string{"DECISIONS_ENABLED", "DECISIONS_TOKEN", "DECISIONS_URL", "DECISIONS_ENVIRONMENT", "DECISIONS_DEPLOY", "DECISIONS_USER_DETAILS", "DECISIONS_SECURITY_CAPTURE", "DECISIONS_SECURITY_ENFORCE", "DECISIONS_SECURITY_IP_HEADER", "DECISIONS_CAPTURE_CACHE_KEYS", "DECISIONS_CAPTURE_PAYLOAD_EXCEPT", "DECISIONS_CAPTURE_BINDING_STRINGS", "DECISIONS_CAPTURE_SOURCE", "DECISIONS_APP_KEY", "APP_KEY", "APP_ENV"}

func cleanEnv(t *testing.T) {
	t.Helper()
	for _, name := range configEnv {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDefaults(t *testing.T) {
	cleanEnv(t)
	c := ConfigFromEnv()
	host, _ := os.Hostname()
	want := Config{URL: "https://decisions.site", Environment: "production", Server: host, BufferSize: 1000, Sample: map[string]float64{}, Capture: CaptureConfig{BindingStrings: "masked"}, FlushInterval: time.Second, Timeout: time.Second}
	for _, name := range []string{"request", "job", "command", "task", "query", "cache", "mail", "notification", "http", "log", "exception", "schedule", "security"} {
		want.Sample[name] = 1
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("defaults: got %#v, want %#v", c, want)
	}
}

func TestEnvironment(t *testing.T) {
	cleanEnv(t)
	values := map[string]string{"DECISIONS_ENABLED": "yes", "DECISIONS_TOKEN": "synthetic-token", "DECISIONS_URL": "https://example.invalid", "DECISIONS_ENVIRONMENT": "test", "DECISIONS_DEPLOY": "revision", "DECISIONS_USER_DETAILS": "on", "DECISIONS_SECURITY_CAPTURE": "1", "DECISIONS_SECURITY_ENFORCE": "true", "DECISIONS_SECURITY_IP_HEADER": "edge-ip", "DECISIONS_CAPTURE_CACHE_KEYS": "yes", "DECISIONS_CAPTURE_PAYLOAD_EXCEPT": " one/*, , two/* ", "DECISIONS_CAPTURE_BINDING_STRINGS": "scrubbed", "DECISIONS_CAPTURE_SOURCE": "on", "DECISIONS_APP_KEY": "synthetic-app-value", "APP_KEY": "fallback", "APP_ENV": "fallback-env"}
	for k, v := range values {
		t.Setenv(k, v)
	}
	c := ConfigFromEnv()
	checks := map[string]bool{"enabled": c.Enabled, "token": c.Token == values["DECISIONS_TOKEN"], "url": c.URL == values["DECISIONS_URL"], "environment": c.Environment == "test", "deploy": c.Deploy == "revision", "user": c.UserDetails, "capture": c.Security.Capture, "enforce": c.Security.Enforce, "header": c.Security.IPHeader == "edge-ip", "keys": c.Capture.CacheKeys, "except": reflect.DeepEqual(c.Capture.PayloadExcept, []string{"one/*", "two/*"}), "strings": c.Capture.BindingStrings == "scrubbed", "source": c.Capture.Source, "appkey": c.AppKey == "synthetic-app-value"}
	for name, ok := range checks {
		t.Run(name, func(t *testing.T) {
			if !ok {
				t.Error("incorrect value")
			}
		})
	}
	t.Setenv("DECISIONS_APP_KEY", "")
	os.Unsetenv("DECISIONS_APP_KEY")
	t.Setenv("DECISIONS_ENVIRONMENT", "")
	os.Unsetenv("DECISIONS_ENVIRONMENT")
	c = ConfigFromEnv()
	if c.AppKey != "fallback" || c.Environment != "fallback-env" {
		t.Error("fallbacks not applied")
	}
}

func TestBooleans(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  bool
	}{{"true", true}, {"TRUE", true}, {"1", true}, {"yes", true}, {"on", true}, {"false", false}, {"0", false}, {"no", false}, {"off", false}, {"invalid", false}} {
		t.Run(tc.input, func(t *testing.T) {
			cleanEnv(t)
			t.Setenv("DECISIONS_USER_DETAILS", tc.input)
			if got := ConfigFromEnv().UserDetails; got != tc.want {
				t.Errorf("got %v", got)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name, url, token string
		enabled          bool
		buffer, want     int
		bad              bool
	}{{"disabled", "https://example.invalid", "", true, 1000, 1000, false}, {"cap", "https://example.invalid", "synthetic-token", true, 5001, 5000, false}, {"boundary", "https://example.invalid", "synthetic-token", true, 5000, 5000, false}, {"bad", "://synthetic-token", "synthetic-token", true, 1000, 1000, true}, {"userinfo", "https://synthetic-token@example.invalid", "synthetic-token", true, 1000, 1000, true}} {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{URL: tc.url, Token: tc.token, Enabled: tc.enabled, BufferSize: tc.buffer, AppKey: "synthetic-app-value"}
			err := c.Validate()
			if (err != nil) != tc.bad || c.BufferSize != tc.want || (tc.token == "" && c.Enabled) {
				t.Errorf("validation failed: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), tc.token) {
				t.Error("token exposed in error")
			}
			output := fmt.Sprintf("%v %+v %#v", c, c, c)
			if tc.token != "" && strings.Contains(output, tc.token) || strings.Contains(output, c.AppKey) {
				t.Error("credential exposed in formatting")
			}
		})
	}
	cleanEnv(t)
	t.Setenv("DECISIONS_ENABLED", "true")
	if ConfigFromEnv().Enabled {
		t.Error("tokenless environment enabled")
	}
}
