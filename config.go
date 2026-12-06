// Package decisions provides configuration for the monitoring client.
package decisions

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Config controls monitoring capture and delivery.
type Config struct {
	// Enabled enables capture when a token is present.
	Enabled bool
	// Token authenticates delivery.
	Token string
	// URL is the delivery base URL.
	URL string
	// Environment labels the application environment.
	Environment string
	// Deploy identifies the deployment.
	Deploy string
	// Server identifies the host.
	Server string
	// UserDetails enables capture of user details.
	UserDetails bool
	// BufferSize sets the maximum batch record count.
	BufferSize int
	// IgnorePaths lists request path patterns to ignore.
	IgnorePaths []string
	// IgnoreCommands lists command patterns to ignore.
	IgnoreCommands []string
	// IgnoreJobs lists job patterns to ignore.
	IgnoreJobs []string
	// IgnoreErrors lists error types to ignore.
	IgnoreErrors []string
	// Sample sets per-record-type sampling probabilities.
	Sample map[string]float64
	// Security controls security features.
	Security SecurityConfig
	// Capture controls optional data capture.
	Capture CaptureConfig
	// AppKey keys application HMACs.
	AppKey string
	// FlushInterval sets the periodic flush interval.
	FlushInterval time.Duration
	// Timeout sets the delivery timeout.
	Timeout time.Duration
}

// SecurityConfig controls optional security capture and enforcement.
type SecurityConfig struct {
	// Capture enables security capture.
	Capture bool
	// Enforce enables security enforcement.
	Enforce bool
	// IPHeader lists trusted client IP headers.
	IPHeader string
	// WatchedModels lists models watched for security changes.
	WatchedModels []string
}

// CaptureConfig controls optional capture of potentially sensitive data.
type CaptureConfig struct {
	// CacheKeys enables capture of scrubbed cache keys.
	CacheKeys bool
	// SessionStore identifies the session cache store.
	SessionStore string
	// SessionDriver identifies the session driver.
	SessionDriver string
	// SessionCookie identifies the session cookie prefix.
	SessionCookie string
	// SessionPrefixes identifies application-specific session cache keys.
	SessionPrefixes []string
	// Payloads enables request payload capture.
	Payloads bool
	// PayloadExcept lists paths excluded from payload capture.
	PayloadExcept []string
	// Bindings enables query binding capture.
	Bindings bool
	// BindingStrings selects masked or scrubbed string handling.
	BindingStrings string
	// Source enables exception source capture.
	Source bool
}

// ConfigFromEnv constructs a config using supported environment variables.
func ConfigFromEnv() Config {
	token := os.Getenv("DECISIONS_TOKEN")
	server, _ := os.Hostname()
	sample := make(map[string]float64)
	for _, name := range []string{"request", "job", "command", "task", "query", "cache", "mail", "notification", "http", "log", "exception", "schedule", "security"} {
		sample[name] = 1
	}
	c := Config{
		Enabled: envBool("DECISIONS_ENABLED", token != ""), Token: token,
		URL:         envString("DECISIONS_URL", "https://decisions.site"),
		Environment: envString("DECISIONS_ENVIRONMENT", envString("APP_ENV", "production")),
		Deploy:      os.Getenv("DECISIONS_DEPLOY"), Server: server,
		UserDetails: envBool("DECISIONS_USER_DETAILS", false), BufferSize: 1000, Sample: sample,
		Security: SecurityConfig{Capture: envBool("DECISIONS_SECURITY_CAPTURE", false), Enforce: envBool("DECISIONS_SECURITY_ENFORCE", false), IPHeader: os.Getenv("DECISIONS_SECURITY_IP_HEADER")},
		Capture:  CaptureConfig{CacheKeys: envBool("DECISIONS_CAPTURE_CACHE_KEYS", false), PayloadExcept: splitList(os.Getenv("DECISIONS_CAPTURE_PAYLOAD_EXCEPT")), BindingStrings: envString("DECISIONS_CAPTURE_BINDING_STRINGS", "masked"), Source: envBool("DECISIONS_CAPTURE_SOURCE", false)},
		AppKey:   envString("DECISIONS_APP_KEY", os.Getenv("APP_KEY")), FlushInterval: time.Second, Timeout: time.Second,
	}
	if c.Token == "" {
		c.Enabled = false
	}
	return c
}

func envString(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}

func envBool(name string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return fallback
	}
}

func splitList(value string) []string {
	var result []string
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			result = append(result, part)
		}
	}
	return result
}

// Validate disables capture without a token, caps the buffer, and checks the URL.
func (c *Config) Validate() error {
	if c.Token == "" {
		c.Enabled = false
	}
	if c.BufferSize > 5000 {
		c.BufferSize = 5000
	}
	u, err := url.Parse(c.URL)
	if err != nil || u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid decisions URL")
	}
	return nil
}

// String returns a representation that omits credentials.
func (c Config) String() string {
	return fmt.Sprintf("Config{Enabled:%t Token:[REDACTED] URL:[REDACTED] Environment:[REDACTED] Deploy:[REDACTED] Server:[REDACTED] UserDetails:%t BufferSize:%d AppKey:[REDACTED]}", c.Enabled, c.UserDetails, c.BufferSize)
}

// GoString returns a representation that omits credentials.
func (c Config) GoString() string { return c.String() }
