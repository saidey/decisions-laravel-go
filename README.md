# decisions-laravel-go

A monitoring client for [decisions.site](https://decisions.site) for Go applications, with first-class adapters for `go.laravel.com`. The root package uses only the Go standard library. The `laravel` adapter imports the framework.

## Install

```sh
go get github.com/saidey/decisions-laravel-go
```

## Quick start: go.laravel.com

Set `DECISIONS_TOKEN` to your project environment token, then construct the client once and close it during shutdown. `ConfigFromEnv` supplies defaults; `New` creates the HTTP ingest transport unless a transport is supplied. `Close` flushes pending records; use a bounded context during shutdown.

```go
cfg := decisions.ConfigFromEnv()
client, err := decisions.New(cfg)
if err != nil { /* handle configuration error */ }
// At shutdown: client.Close(ctx)
```

Import the root as `decisions` and `github.com/saidey/decisions-laravel-go/laravel` as `adapter`. Integrate the following at your application's actual registration and execution boundaries (see the runnable offline `examples/laravelgo`):

- Add `adapter.Middleware(client)` to the request pipeline and `adapter.QueryListener(client, existingListener)` as the database listener. The listener sees successful queries, without bindings.
- Set `queue.Config.Events` to `adapter.JobEvents(client)` and return `adapter.JobMiddleware(client)` from each instrumented job's `Middleware`. In your worker loop call `adapter.ProcessJob(ctx, worker, reserved)` for each reserved job so execution and events share a trace.
- Set `schedule.Config.Events` to `event.New(adapter.TaskEvents(client))`; call `adapter.ScheduleInventory(ctx, client, schedule)` after defining the schedule. Wrap each command entrypoint with `adapter.WrapCommand(client, name, run)` and invoke the returned function.
- Register `adapter.WrapCacheStore(client, store, name)` for each cache store. Register `adapter.WrapMailTransport(client, mailTransport)` for each mailer, including workers. Wrap each actual notification channel delivery with `adapter.WrapNotificationDelivery(client, notification, channel, send)` and invoke it.
- Wrap a `slog.Handler` with `decisions.NewSlogHandler(client, handler)`, and use `decisions.NewTransport(client, existingRoundTripper)` on outgoing HTTP clients. Defer `decisions.Recover(ctx, client)` at an appropriate panic boundary; it records and re-panics by default. `WithSwallowedPanics` opts into swallowing instead.

For example, worker integration uses the framework's existing worker and reserved job:

```go
processed, err := adapter.ProcessJob(ctx, worker, reserved)
```

Handle the result and error as your worker normally does. The library does not install a worker loop for you.

## Quick start: net/http

There is currently **no net/http request middleware**. Start a trace in your handler, pass its context to downstream calls, and manually record the request or other events. Install the slog handler and outgoing transport separately:

```go
ctx, _ := decisions.WithTrace(r.Context())
logger := slog.New(decisions.NewSlogHandler(client, existingHandler))
logger.InfoContext(ctx, "request started")
client.Record(ctx, map[string]any{"t": "log", "level": "info", "message": "request handled"})
httpClient := &http.Client{Transport: decisions.NewTransport(client, http.DefaultTransport)}
```

Pass `ctx` to outgoing requests with `http.NewRequestWithContext`. The transport observes timing, not headers or bodies, and excludes the configured ingest host. See `examples/nethttp` for a complete offline example with a fake round tripper and `transport.Fake`. Run either example with `go run ./examples/nethttp` or `go run ./examples/laravelgo`; neither contacts a server.

## Configuration

The table describes `ConfigFromEnv()` defaults, not the zero value of a manually constructed `Config`. A missing token always disables capture, even when `DECISIONS_ENABLED` is true. There are no environment variables for fields marked `—`.

| Config field | Environment variable | Default |
| --- | --- | --- |
| `Enabled` | `DECISIONS_ENABLED` | true when token is set, otherwise false |
| `Token` | `DECISIONS_TOKEN` | empty |
| `URL` | `DECISIONS_URL` | `https://decisions.site` |
| `Environment` | `DECISIONS_ENVIRONMENT`, fallback `APP_ENV` | `production` |
| `Deploy` | `DECISIONS_DEPLOY` | empty |
| `Server` | — | OS hostname |
| `UserDetails` | `DECISIONS_USER_DETAILS` | false |
| `BufferSize` | — | 1000 records (validation caps at 5000) |
| `IgnorePaths`, `IgnoreCommands`, `IgnoreJobs`, `IgnoreErrors` | — | nil |
| `Sample` | — | 1.0 for request, job, command, task, query, cache, mail, notification, http, log, exception, schedule and security |
| `Security.Capture` | `DECISIONS_SECURITY_CAPTURE` | false |
| `Security.Enforce` | `DECISIONS_SECURITY_ENFORCE` | false |
| `Security.IPHeader` | `DECISIONS_SECURITY_IP_HEADER` | empty |
| `Security.WatchedModels` | — | nil |
| `Capture.Payloads` | — | false |
| `Capture.PayloadExcept` | `DECISIONS_CAPTURE_PAYLOAD_EXCEPT` | nil; comma-separated paths |
| `Capture.Bindings` | — | false |
| `Capture.BindingStrings` | `DECISIONS_CAPTURE_BINDING_STRINGS` | `masked` |
| `Capture.Source` | `DECISIONS_CAPTURE_SOURCE` | false |
| `AppKey` | `DECISIONS_APP_KEY`, fallback `APP_KEY` | empty |
| `FlushInterval` | — | 1 second |
| `Timeout` | — | 1 second |

Payloads and query bindings are off by default. Cache keys are always hashed with the application key; without it they are redacted. Security capture and enforcement are independently off; request IP and user agent are captured only with security capture. Sensitive fields and headers are recursively masked case-insensitively, including normalized identity-document field names, as in the PHP client; plain `id`, `user_id`, and `team_id` are retained. Value scrubbing also masks common credential and identity patterns. Review the data and redaction settings before opting into capture; pattern matching cannot recognize every secret.

## Security

With security capture enabled, valid client IP addresses on security and request events are sent unhashed (needed for IP blocking), as in the PHP client; identifiers and token keys are HMAC-hashed. Client identity fields in other event types and nested context are masked more strictly than in PHP.

Security events, request signals and posture require explicit caller wiring. `StartSecurityFeed` uses application-supplied `SecurityHandlers` callbacks for enforcement: the library never blocks IPs itself. Only enable enforcement when the application supplies the appropriate actions. The project token is used as a Bearer credential and as an HMAC key for security identifiers; avoid logging or embedding it in source. The application key separately keys cache hashes. Feed command deduplication is per Client. Multiple Clients, processes or a restart can repeat a command after an acknowledgement fails, so callbacks must be idempotent. When the deduplication store is full, new commands are left unacknowledged for a later retry.

## Known limitations

- Framework-recovered request panics are recorded as 500 responses. Stream body time is excluded; only the action phase is measured.
- Built-in `queue:work`, synchronous dispatch, and commands not explicitly wrapped are not covered by the worker/command wrappers.
- Sub-minute `Repeat` intervals are omitted from schedule inventory; its five-field cron expression is unchanged.
- Queued notifications need the delivery wrapper inside the worker. Mail transport instrumentation records successful deliveries, not queueing or rendering failures.
- Request security signals and posture helpers require caller wiring; auth and watched-model events also require explicit integration.

## Licence

MIT.
