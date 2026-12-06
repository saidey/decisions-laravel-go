package decisions

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/saidey/decisions-laravel-go/redact"
)

// SecuritySensor tracks the process-local posture interval. Reuse one per client.
type SecuritySensor struct {
	mu   sync.Mutex
	last time.Time
}

// Posture contains application-owned configuration; unknown values may be nil.
type Posture struct {
	// Debug is the application debug setting.
	Debug any
	// Environment is the application environment.
	Environment any
	// SessionSecure is the secure session setting.
	SessionSecure any
	// HTTPSForced indicates whether HTTPS is forced.
	HTTPSForced bool
	// ClientVersion is the client version.
	ClientVersion string
	// PHPVersion is the PHP version.
	PHPVersion string
	// LaravelVersion is the Laravel version.
	LaravelVersion string
}

// RecordPosture reports caller-supplied posture at most once per hour per sensor.
func (s *SecuritySensor) RecordPosture(ctx context.Context, c *Client, p Posture, info SecurityContext) {
	if s == nil || c == nil || !c.cfg.Security.Capture {
		return
	}
	s.mu.Lock()
	now := c.clock()
	if !s.last.IsZero() && s.last.After(now.Add(-time.Hour)) {
		s.mu.Unlock()
		return
	}
	s.last = now
	s.mu.Unlock()
	fields := securityFields(info)
	fields["app"] = map[string]any{"debug": p.Debug, "env": p.Environment}
	fields["session"] = map[string]any{"secure": p.SessionSecure}
	fields["https_forced"] = p.HTTPSForced
	fields["client_version"] = p.ClientVersion
	fields["php_version"] = p.PHPVersion
	fields["laravel_version"] = p.LaravelVersion
	securityRecord(ctx, c, "posture", fields)
}

var defaultSecurityProbes = []string{"/.env", "/.git", "/wp-admin", "/wp-login.php", "/xmlrpc.php", "phpmyadmin", "/vendor/phpunit", "../", "/.aws", "/server-status", "/actuator", "/cgi-bin"}

// SecurityProbe reports whether path contains a configured scanner probe, ignoring case.
// A nil probes slice selects PHP's defaults; an empty slice disables detection.
func SecurityProbe(path string, probes []string) bool {
	if probes == nil {
		probes = defaultSecurityProbes
	}
	path = strings.ToLower(path)
	for _, probe := range probes {
		if probe != "" && strings.Contains(path, strings.ToLower(probe)) {
			return true
		}
	}
	return false
}

// SecurityRequest describes the response and the route information available to the caller.
type SecurityRequest struct {
	SecurityContext
	// Status is the response status.
	Status int
	// Path is the request path.
	Path string
	// Route is the route name, when available.
	Route string
	// ThrottleKey is the optional rate-limit key.
	ThrottleKey *string
	// Probes overrides the default scanner probe patterns.
	Probes []string
}

// RecordSecurityRequest records PHP's status and scanner security signals.
func RecordSecurityRequest(ctx context.Context, c *Client, req SecurityRequest) {
	if c == nil || !c.cfg.Security.Capture {
		return
	}
	kind := ""
	switch req.Status {
	case 403:
		kind = "forbidden"
	case 419:
		kind = "csrf"
	case 429:
		kind = "rate_limited"
	case 401:
		kind = "unauthenticated"
	case 404:
		if SecurityProbe(req.Path, req.Probes) {
			kind = "probe"
		}
	}
	if kind == "" {
		return
	}
	fields := securityFields(req.SecurityContext)
	route := req.Route
	if route == "" {
		route = redact.URL(req.Path, false)
	}
	fields["route"] = route
	if kind == "probe" {
		fields["path"] = redact.URL(req.Path, false)
	}
	if kind == "rate_limited" && req.ThrottleKey != nil {
		mac := hmac.New(sha256.New, []byte(c.cfg.Token))
		mac.Write([]byte(*req.ThrottleKey))
		fields["key"] = hex.EncodeToString(mac.Sum(nil))
	}
	securityRecord(ctx, c, kind, fields)
}

func recordAuthKind(ctx context.Context, c *Client, info SecurityContext, kind string) {
	securityRecord(ctx, c, kind, securityFields(info))
}

// RecordPasswordReset records a password reset.
func RecordPasswordReset(ctx context.Context, c *Client, info SecurityContext) {
	recordAuthKind(ctx, c, info, "password_reset")
}

// RecordVerified records email verification.
func RecordVerified(ctx context.Context, c *Client, info SecurityContext) {
	recordAuthKind(ctx, c, info, "verified")
}

// RecordTwoFactorEnabled records enabling two-factor authentication.
func RecordTwoFactorEnabled(ctx context.Context, c *Client, info SecurityContext) {
	recordAuthKind(ctx, c, info, "two_factor_enabled")
}

// RecordTwoFactorDisabled records disabling two-factor authentication.
func RecordTwoFactorDisabled(ctx context.Context, c *Client, info SecurityContext) {
	recordAuthKind(ctx, c, info, "two_factor_disabled")
}

// TokenMetadata contains only the token model fields PHP exports, never its value.
type TokenMetadata struct {
	// TokenableID is the token owner identifier.
	TokenableID any
	// TokenableType is the token owner type.
	TokenableType string
	// Name is the token name.
	Name string
	// Abilities lists the token abilities.
	Abilities []string
}

func recordToken(ctx context.Context, c *Client, info SecurityContext, token TokenMetadata, kind string) {
	fields := securityFields(info)
	scrub := redact.Scrub{}
	abilities := make([]string, len(token.Abilities))
	for i, v := range token.Abilities {
		abilities[i] = scrub.Scrub(v)
	}
	fields["tokenable_id"] = token.TokenableID
	fields["tokenable_type"] = token.TokenableType
	fields["name"] = scrub.Scrub(token.Name)
	fields["abilities"] = abilities
	securityRecord(ctx, c, kind, fields)
}

// RecordTokenCreated records token metadata after creation.
func RecordTokenCreated(ctx context.Context, c *Client, info SecurityContext, token TokenMetadata) {
	recordToken(ctx, c, info, token, "token_created")
}

// RecordTokenDeleted records token metadata after revocation or deletion.
func RecordTokenDeleted(ctx context.Context, c *Client, info SecurityContext, token TokenMetadata) {
	recordToken(ctx, c, info, token, "token_deleted")
}
