# PLAT-66 B2 adapter review

Verdict: **FIX FIRST**. Reviewed `integ/plat66-b1...integ/plat66-b2`, head `3164dc6ad4bb7088472f3620bf3efb53e679f532`. The older B1 merge and B1 core are outside this review. Reference: PHP `src/Sensors` and go.laravel.com v0.1.1. The supplied graph indexes the decisions.site application, not this separate library; framework and consumer behavior were checked in source. This is a scoped review, not a full security audit. Security Engineer review is needed for P1 and the feed finding.

## Findings

- **P1 - `laravel/request.go:65` - Concrete matched route values are sent in `path`.** PHP sends the route template for both `route` and `path` on a matched route. Go sends the concrete escaped path, and the central URL scrubber only replaces recognizable patterns. For `/patients/Alice`, for example, `Alice` survives, even though PHP would send `/patients/{patient}`. This exports extra user data regardless of payload capture. Use the matched route template for `path`; add tests for ordinary non-pattern identifiers, encoded paths and unmatched routes. Security Engineer.
- **P2 - `laravel/jobs.go:49` - Successful jobs use `ok`, but PHP uses `processed`.** The monitoring consumer's job counters recognize `processed`, `released`, and `failed`; successful Go jobs therefore do not increment processed counts. Map success to `processed` and test the actual monitoring consumer contract, including other framework outcomes.
- **P2 - `security_feed.go:131` - Feed capacity is checked after the callback.** Once 4,096 outcomes are retained, each new command can execute its callback but is neither retained nor acknowledged; a subsequent poll executes it again while still fresh. Multiple feed instances/processes and restarts also have independent memory, so duplicate side effects are possible after failed acknowledgements. Reserve a shared durable command ID before invoking the callback, bound admission before side effects, and test saturation, retry, restart and concurrent consumers. Security Engineer.
- **P2 - `laravel/schedule.go:64` - Inventory lock is shared by all clients with the same deploy string, including the default empty string.** Independent applications/environments on the same host suppress one another's inventory for an hour. A disabled or sampled-out client also creates the stamp before `Record` can reject the event. Scope the lock to a stable project/environment/deploy identity and avoid recording the stamp when capture cannot be accepted; test independent clients and disabled capture.
- **P3 - `laravel/request.go:53` - Payload capture omits query parameters.** PHP's request input includes query values alongside body input; Go only parses the body and therefore loses query-only input when payload capture is enabled. Match PHP's input merge and exclusions without recording uploaded files; test query-only, collisions and each supported body type.

## Sensor field parity

Common client envelope fields `at`, `trace`, and security `ts` are added centrally; lifecycle fields include `offset_ms` and `phase_id` where a trace/phase exists. The table compares sensor payload fields, including conditional fields; matching names do not imply identical lifecycle coverage.

| Event | PHP fields | Go fields / assessment |
| --- | --- | --- |
| request | method, route, path, status, user, optional user_name, ip, ua, payload; lifecycle ms, started_at, phases | Same fields; matched path differs and leaks values (P1); query input missing (P3); only action phase available. |
| query | ms, sql, connection, connection_type, file, line, lifecycle timing | Same fields; framework exposes successful queries only and no bindings. |
| job | ms, class, queue, attempt, status, lifecycle timing | Same main fields; success value differs (P2); dispatch events unavailable and explicit worker wrapper required. |
| command | ms, name, exit | Match; explicit wrapped entrypoints only. |
| task | ms, command, cron, status | Match; framework event semantics differ for background tasks. |
| schedule | at, tasks containing command, cron, timezone | Match fields, at added centrally; UTC and no sub-minute inventory expression; lock collision (P2). |
| cache | ms, key, op, store, lifecycle timing | Match; values excluded. Key privacy awaits B1 sync. |
| mail | ms, class, to_count, lifecycle timing | Match; actual transport delivery only. |
| notification | ms, class, channel, lifecycle timing | Match; explicit delivery wrapper required. |
| http | ms, method, host, url, status, lifecycle timing | Match; no headers or bodies; configured ingest hostname excluded. |
| log | level, channel, message, context | Match fields; Go applies additional adapter scrubbing, contrary to the single-redaction-point contract. |
| exception | class, message, file, line, trace_frames (file, line, function, in_app, optional source), handled, user, optional user_name/user_email | Match fields; Go uses Go stack/frame semantics. |
| security auth | kind, ts, at, ip, ua, user; guard for login/logout/failed/lockout, identifier for failed login | Same field names when called; callbacks must explicitly supply identity. |
| security request | common security fields, route; probe path; optional rate-limit key | Match fields; explicit caller wiring. |
| security privileged | common security fields, actor, subject {class,key}, action, changed | Match fields; explicit watched-model listeners. |
| security token | common security fields, tokenable_id, tokenable_type, name, abilities | Match fields; explicit caller instrumentation. |
| security posture | common security fields, app {debug,env}, session {secure}, https_forced, client_version, php_version, laravel_version | Match fields; caller supplies values. |

Adapters perform additional scrubbing in `laravel/request.go`, `laravel/schedule.go`, `security.go`, `security_signals.go`, `slog.go`, and `errors.go`; centralization should be reconciled with the stated privacy contract. Slog forwards synchronously to the supplied handler, so its blocking behavior is that handler's; the recorder itself queues without waiting for transport. The context recursion guard covers client transport calls that retain the supplied context. Recover re-panics by default; swallowing is an explicit option. Feed callbacks are synchronous; stop waits for callbacks and transport to honor cancellation. CIDR minimum prefix limits are checked, and the inventory stamp uses O_EXCL with 0600 in TempDir; the separate lock uses flock. A complete per-adapter goroutine-count audit was not performed. No claim of cross-process feed deduplication is made.

## Expected B1 sync, not findings

- Update cache key capture and README: fully opaque HMAC, remove `Capture.CacheKeys` option and its documentation.
- Update all `WithTrace` / `NewTraceID` callers for error returns and define failure behavior.
- Remove duplicate request IP/UA gating as appropriate once the client enforces `Security.Capture`; retain the PHP field contract.

## Checks

Offline environment: `GOCACHE=$HOME/code/decisions-laravel-go-wt/.gocache-laneB GOFLAGS=-mod=mod GOPROXY=off`. No external network used; loopback tests permitted.

- `go vet ./...`: exit 0, seven packages, no diagnostics.
- `go test -race -count=3 ./...`: exit 0, 565 passed across seven packages as reported by the runner, zero failed. Existing tests include concurrent trace checks; no independent per-adapter goroutine-count checks were added.
- `go build ./examples/...`: exit 0, two example packages.
- `git diff --check integ/plat66-b1...integ/plat66-b2`: exit 0.
- Delta hostname, email, secret and private-path pattern sweep: no real credentials or private paths found; examples use loopback, reserved `.invalid`/`.test` addresses and synthetic values. The documented service URL is the public product endpoint. A pattern sweep cannot establish absence of every secret.
