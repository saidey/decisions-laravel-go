package decisions

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"math/rand"
	"net/netip"
	"regexp"
	"sync"
	"time"

	"github.com/saidey/decisions-laravel-go/wire"
)

// SecurityHandlers provides application-owned enforcement actions.
type SecurityHandlers struct {
	// OnBlockIP applies a valid block until its expiry.
	OnBlockIP func(context.Context, string, time.Time) error
	// OnLogoutUser revokes a user's sessions.
	OnLogoutUser func(context.Context, string) error
	// OnDisableUser disables a user.
	OnDisableUser func(context.Context, string) error
}

var securityCommandID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type securityTransport interface {
	FetchSecurity(context.Context) (wire.Feed, error)
	Ack(context.Context, string, wire.Ack) error
}
type securityOutcome struct {
	ack      wire.Ack
	expires  time.Time
	inflight bool
}

// Outcomes are shared by feed loops in this process and bounded globally.
type securityCommandKey struct {
	project [32]byte
	id      string
}

func securityKey(c *Client, id string) securityCommandKey {
	return securityCommandKey{sha256.Sum256([]byte(c.cfg.URL + "\x00" + c.cfg.Token)), id}
}

var securitySeen = struct {
	sync.Mutex
	commands map[securityCommandKey]securityOutcome
}{commands: make(map[securityCommandKey]securityOutcome)}

func reserveSecurityCommand(c *Client, id string, now time.Time) (securityOutcome, bool, bool) {
	securitySeen.Lock()
	defer securitySeen.Unlock()
	for k, v := range securitySeen.commands {
		if !v.inflight && !v.expires.After(now) {
			delete(securitySeen.commands, k)
		}
	}
	key := securityKey(c, id)
	if v, ok := securitySeen.commands[key]; ok {
		return v, false, true
	}
	if len(securitySeen.commands) >= 4096 {
		return securityOutcome{}, false, false
	}
	securitySeen.commands[key] = securityOutcome{inflight: true}
	return securityOutcome{}, true, false
}

func finishSecurityCommand(c *Client, id string, ack wire.Ack, now time.Time) {
	securitySeen.Lock()
	defer securitySeen.Unlock()
	securitySeen.commands[securityKey(c, id)] = securityOutcome{ack: ack, expires: now.Add(900 * time.Second)}
}

// StartSecurityFeed starts a cancellable, serial feed loop when enforcement is enabled.
// stop cancels the loop and waits for its in-flight request and callbacks to return.
// Deduplication is per process; callbacks must be idempotent because another process
// or a restart can repeat a command whose acknowledgement failed.
func StartSecurityFeed(ctx context.Context, c *Client, handlers SecurityHandlers) (stop func()) {
	if c == nil || !c.cfg.Enabled || !c.cfg.Security.Enforce || ctx.Err() != nil {
		return func() {}
	}
	t, ok := c.transport.(securityTransport)
	if !ok {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(done)
		blocks := map[string]time.Time{}
		for ctx.Err() == nil {
			reqCtx, reqCancel := context.WithTimeout(ctx, c.cfg.Timeout)
			feed, err := t.FetchSecurity(reqCtx)
			reqCancel()
			delay := 60
			if err == nil {
				if feed.Refresh > 0 {
					delay = feed.Refresh
				}
				now := time.Now()
				for k, v := range blocks {
					if !v.After(now) {
						delete(blocks, k)
					}
				}
				for _, b := range feed.Blocks {
					if ctx.Err() != nil {
						break
					}
					p, e := netip.ParsePrefix(b.Value)
					if e != nil {
						if a, err := netip.ParseAddr(b.Value); err == nil {
							p = netip.PrefixFrom(a, a.BitLen())
							e = nil
						}
					}
					if e != nil || p.Addr().Zone() != "" || (p.Addr().Is4() && p.Bits() < 16) || (p.Addr().Is6() && p.Bits() < 32) || b.ExpiresAt <= now.Unix() || handlers.OnBlockIP == nil {
						continue
					}
					key := p.String()
					until := time.Unix(b.ExpiresAt, 0)
					if old, ok := blocks[key]; ok && old.Equal(until) {
						continue
					}
					if len(blocks) < 4096 && handlers.OnBlockIP(ctx, key, until) == nil {
						blocks[key] = until
					}
				}
				for _, cmd := range feed.Commands {
					if !securityCommandID.MatchString(cmd.ID) {
						continue
					}
					if ctx.Err() != nil {
						break
					}
					v, reserved, exists := reserveSecurityCommand(c, cmd.ID, now)
					if exists {
						if !v.inflight {
							_ = t.Ack(ctx, cmd.ID, v.ack)
						}
						continue
					}
					if !reserved {
						continue
					}
					a := wire.Ack{Status: "failed", Result: "unsupported"}
					if cmd.IssuedAt <= now.Unix()-600 {
						a.Result = "stale"
					} else {
						var user string
						if cmd.Type == "logout_user" || cmd.Type == "disable_user" {
							if json.Unmarshal(cmd.User, &user) != nil || user == "" {
								a.Result = "command failed"
							} else {
								fn := handlers.OnLogoutUser
								if cmd.Type == "disable_user" {
									fn = handlers.OnDisableUser
								}
								if fn != nil {
									if fn(ctx, user) == nil {
										a.Status = "done"
										a.Result = "done"
									} else {
										a.Result = "command failed"
									}
								}
							}
						}
					}
					finishSecurityCommand(c, cmd.ID, a, time.Now())
					_ = t.Ack(ctx, cmd.ID, a)
				}
			}
			wait := time.Duration(delay) * time.Second
			wait += time.Duration(rand.Int63n(int64(wait/10 + 1)))
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
				return
			case <-timer.C:
			}
		}
	}()
	return func() { once.Do(func() { cancel(); <-done }) }
}
