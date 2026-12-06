package decisions

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// SecurityContext supplies the auth guard and user identity for an explicit security event.
// Applications must call the auth helpers because the framework has no auth events.
type SecurityContext struct {
	// Guard is the authentication guard.
	Guard string
	// User is the authenticated user identifier, when present.
	User string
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
	securityRecord(ctx, c, "login_failed", map[string]any{"guard": info.Guard, "user": info.User, "identifier": hex.EncodeToString(mac.Sum(nil))})
}

// RecordLockout records an application-reported lockout.
func RecordLockout(ctx context.Context, c *Client, info SecurityContext) {
	securityRecord(ctx, c, "lockout", map[string]any{"guard": info.Guard, "user": info.User})
}

// RecordLogin records an application-reported successful login.
func RecordLogin(ctx context.Context, c *Client, info SecurityContext) {
	securityRecord(ctx, c, "login", map[string]any{"guard": info.Guard, "user": info.User})
}

// RecordLogout records an application-reported logout.
func RecordLogout(ctx context.Context, c *Client, info SecurityContext) {
	securityRecord(ctx, c, "logout", map[string]any{"guard": info.Guard, "user": info.User})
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
