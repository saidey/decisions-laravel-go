package decisions

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"

	"github.com/saidey/decisions-laravel-go/redact"
)

// SecurityContext supplies the auth guard and user identity for an explicit security event.
// Applications must call the auth helpers because the framework has no auth events.
// With security capture enabled, valid client IP addresses on security and request
// events are sent unhashed for IP blocking, matching PHP. Other event types mask
// client identity fields more strictly than PHP;
// identifiers and token keys are HMAC-hashed, matching the PHP client.
type SecurityContext struct {
	// Guard is the authentication guard.
	Guard string
	// User is the authenticated user identifier, when present.
	User string
	// IP and UserAgent describe the current request, if any.
	IP string
	// UserAgent is the current request user agent, if any.
	UserAgent string
}

func securityFields(info SecurityContext) map[string]any {
	ua := (redact.Scrub{}).Scrub(info.UserAgent)
	if len(ua) > 255 {
		ua = ua[:255]
		for !utf8.ValidString(ua) {
			ua = ua[:len(ua)-1]
		}
	}
	return map[string]any{"ip": info.IP, "ua": ua, "user": info.User}
}

func securityRecord(ctx context.Context, c *Client, kind string, fields map[string]any) {
	if c == nil || !c.cfg.Security.Capture {
		return
	}
	fields["t"] = "security"
	fields["kind"] = kind
	c.Record(ctx, fields)
}

// RecordFailedLogin records a failed login with a normalized, token-keyed identifier hash.
func RecordFailedLogin(ctx context.Context, c *Client, info SecurityContext, identifier string) {
	if c == nil || !c.cfg.Security.Capture {
		return
	}
	mac := hmac.New(sha256.New, []byte(c.cfg.Token))
	_, _ = mac.Write([]byte(strings.ToLower(strings.TrimSpace(identifier))))
	fields := securityFields(info)
	fields["guard"] = info.Guard
	fields["identifier"] = hex.EncodeToString(mac.Sum(nil))
	securityRecord(ctx, c, "login_failed", fields)
}

// RecordLockout records an application-reported lockout.
func RecordLockout(ctx context.Context, c *Client, info SecurityContext) {
	fields := securityFields(info)
	fields["guard"] = info.Guard
	securityRecord(ctx, c, "lockout", fields)
}

// RecordLogin records an application-reported successful login.
func RecordLogin(ctx context.Context, c *Client, info SecurityContext) {
	fields := securityFields(info)
	fields["guard"] = info.Guard
	securityRecord(ctx, c, "login", fields)
}

// RecordLogout records an application-reported logout.
func RecordLogout(ctx context.Context, c *Client, info SecurityContext) {
	fields := securityFields(info)
	fields["guard"] = info.Guard
	securityRecord(ctx, c, "logout", fields)
}

// RecordWatchedModel records the names of changed attributes for a configured model.
func RecordWatchedModel(ctx context.Context, c *Client, class string, key any, actor string, action string, changed []string) {
	if c == nil || !c.cfg.Security.Capture {
		return
	}
	watched := false
	for _, name := range c.cfg.Security.WatchedModels {
		if name == class {
			watched = true
			break
		}
	}
	if !watched {
		return
	}
	securityRecord(ctx, c, "privileged", map[string]any{"actor": actor, "subject": map[string]any{"class": class, "key": key}, "action": action, "changed": changed})
}
