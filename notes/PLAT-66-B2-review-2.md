# PLAT-66 B2 security re-review

Verdict: **BLOCK**. Reviewed `main` 3da7180f62eae77303ea36c80e3d632f9ac532b5 to `integ/plat66-b2` d9d275074efd253606c0b3a1cfff9a0e14030ae9, including the B1 sync, URL brace change, adapters, docs, examples, tests and dependencies. The supplied application graph does not index this separate client library. This is a scoped static review and offline test, not a full repository audit. No external network was used.

## Active security issues

- **P1 - `security.go:27` - Raw IP leaves the host in security batches despite this review's explicit no-raw-IP requirement.** A synthetic real Client and `transport.Fake` `RecordFailedLogin` probe with security capture enabled found the raw IP in the serialized batch. The central redactor deliberately restores a valid IP at `redact/redact.go:198`; request capture does so too. Apply the approved privacy contract before export and test the real serialized batch. There is a contract conflict to resolve: the PHP parity table and the receiving application's `app/Monitoring/Security/Events.php:27` expect an IP, while this review brief explicitly prohibits raw IP in the batch. Removing it without a protocol decision may degrade detection. This is a brief-level privacy blocker, not a claim that the IP field was accidentally added beyond PHP.
- **P1 - `errors.go:101` - Exception source capture can block a host request indefinitely.** With `Capture.Source` enabled, a `StackError.Frames()` entry pointing at a FIFO causes synchronous `os.Open` to wait for a writer before the regular-file check. A synthetic local FIFO and real Client reproduced `CaptureError` failing to return within 300 ms; no writer was present. This requires a frame path naming a FIFO (for example an application-supplied stack error or a changed filesystem path); remote attacker control was not established. Open nonblocking and verify the opened descriptor is a regular file, or otherwise ensure source collection cannot block the caller; cover FIFO and symlink cases.

## Issues

- **P3 - `security_test.go:59` - Required repeated race gate fails.** Fixed command IDs are retained in the process-global dedup map across `-count` iterations; the second `TestSecurityFeed` sees cached outcomes and `TestSecurityFeedCapacityAndOverlap` never enters its callback. Isolate IDs or reset state safely between tests without weakening production dedup. `go test -race -count=2 ./...` exited 1: 433 passed, 2 failed; the separate single-iteration run passed. This is test isolation, not proof of a production dedup failure.
- **P4 - exported documentation audit** - AST scan found 33 exported method/field declarations without attached comments. Eleven are methods on unexported implementation types and do not appear as ordinary package API declarations; the count includes these and the second `Prune` declaration. `http.go`: `RoundTrip`; `security.go`: `SecurityContext.UserAgent`; `security_signals.go`: `Posture.Debug`, `Environment`, `SessionSecure`, `HTTPSForced`, `ClientVersion`, `PHPVersion`, `LaravelVersion`; `SecurityRequest.Status`, `Path`, `Route`, `ThrottleKey`, `Probes`; `TokenMetadata.TokenableID`, `TokenableType`, `Name`, `Abilities`; `slog.go`: `Enabled`, `Handle`, `WithAttrs`, `WithGroup`; `laravel/cache.go`: `Get`, `Put`, `CompareAndSwap`, `Increment`, `Forget`, `GetMany`, `PutMany`, `Prune` (two declarations); `laravel/mail_notifications.go`: `Send`, `RecordQueued`. Document public fields and evaluate whether implementation methods need comments.

## Earlier review findings

- Matched route path: **closed in observed probe**. A real router, Client and Fake recorded `/patients/{patient}` for `/patients/Alice`, with `Alice` absent from serialized batches. Encoded-path coverage also exists in `TestRequestTemplateAndInputMerge`.
- Job success status: **closed by source and existing real-worker test**, `queue.Succeeded` maps to `processed`; `Retrying` maps to `released`.
- Feed capacity: **closed for the original in-process capacity-before-callback defect by source and first race iteration**. Reservation precedes callback and is shared among loops. Restart and cross-process callbacks may still repeat after failed ack; README requires idempotent handlers. The repeated-run test failure above limits gate confidence.
- Inventory collision and inactive stamp: **closed for destination/token/environment/deploy scoping and disabled client by source and existing `TestInventoryScopesAndInactive`**. `Active` does not check sampling, so a sampled-out inventory can still create a stamp and suppress the next report; this limitation is documented. Independently derived synthetic scope and inactivity probes were not completed.
- Query payload: **closed in observed query-only probe** with real Client/Fake. Existing tests cover JSON and form merge, body precedence and excluded file parts. Full PHP input-type parity was not independently established.

## Other checks and limitations

- URL braces are decoded only in the path after path segments have been scrubbed; query processing follows separately. The change does not restore a masked segment or query value. It can make an originally literal encoded brace segment visually resemble a route template, so consumers should treat the display as redacted telemetry, not route authority. The fuzz target passed but does not prove all privacy properties.
- Source review found the failed-login HMAC uses the configured token and lowercased trimmed identifier; the independent Fake probe confirmed the raw identifier and token absent. Existing tests check the digest and off capture/enforcement. Capture-off prevents security events; enforcement-off returns before spawning a feed goroutine. The IP exception above is confirmed.
- Feed source uses callbacks, checks IPv4 /16 and IPv6 /32 minimum prefix lengths, bounds reservations and records stale and unsupported acks. Cancellation waits for callbacks, which must cooperate; a user callback can block stop. Separate process/restart dedup is not provided. No claim that every goroutine or every adapter panic path was independently exercised.
- `InventoryScope` hashes a length-delimited destination, deployment and token-derived HMAC; it does not return the token. Security request, posture, auth and token field sets were checked against the earlier PHP parity inventory; complete independent field-by-field PHP source verification remains unfinished. No extra sensor data field was confirmed, but raw IP conflicts with the brief.
- The README configuration table was compared with `config.go`, including defaults, opt-in capture and documented adapter/feed limitations. Delta pattern sweep for credentials, paths and URLs found only synthetic fixtures, reserved/local addresses and the public product URL; this cannot prove all secrets absent. No new inbound endpoint, SQL construction, shell execution, upload handler, unsafe deserialization or permission grant was identified in the inspected delta. Tenant isolation at the server is outside this client delta. Full host-blocking and panic audit across every adapter remains incomplete.

## Commands and evidence

Environment: `GOCACHE=$HOME/code/decisions-laravel-go-wt/.gocache-laneB GOFLAGS=-mod=mod GOPROXY=off`. Tests used synthetic data and local loopback only. Counts below are the runner's reported counts, including its treatment of subtests.

- `go vet ./...`: exit 0, no diagnostics.
- `go test -race -count=2 ./...`: exit 1; 433 passed, 2 failed across seven packages; `TestSecurityFeed` and `TestSecurityFeedCapacityAndOverlap`.
- `go test -race -count=1 ./...`: exit 0; 218 passed in seven packages.
- `go build ./examples/...`: exit 0; two example packages.
- `go test ./redact -run '^$' -fuzz '^FuzzURL$' -fuzztime=15s -parallel=2`: exit 0; 290,975 executions, 73 new interesting inputs, 16 seconds reported.
- `git diff --check main..HEAD`: exit 0.
- External `/tmp/plat66-probe.go`, `go run` with the environment above: exit 0; route template, Alice absence, query presence, raw identifier absence, and token absence all true; raw IP absence false; FIFO capture returned false after 300 ms. The program uses a synthetic stack frame and a temporary FIFO.
- External `/tmp/plat66-docs.go` AST documentation audit: exit 0; 33 declarations listed above.

No product code was changed. Complete the unfinished independent probes and PHP comparison after fixing the blockers, and rerun the exact pre-push review and required gates on the new candidate SHA.
