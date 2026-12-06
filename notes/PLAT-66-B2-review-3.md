# PLAT-66 B2 narrow security re-check

Verdict: **BLOCK**. Reviewed delta `d9d2750..47811f45d39c311dff9edc41958c1ad191e892d5` against review 2. Static review and local Go tests only; no external network. The supplied application graph does not index this separate client library. This is not a complete pre-push review of the eventual main range.

## Active security issues

- **P1 - `laravel/request.go:97`, `redact/redact.go:147` - Raw client IP is exported in non-security events.** With security capture enabled the request adapter inserts the IP in a `request` event and the redactor deliberately preserves it. An independent real Client/Fake probe also serialized a raw top-level IP supplied to a `log` event, because the default redactor does not treat `ip` as sensitive. This exceeds the approved exception for security events and exposes personal data to the telemetry destination. Suppress or redact IPs in non-security events, including caller-supplied fields, and test real serialized batches with capture on and off. This behavior predates the reviewed delta but violates this re-check's explicit privacy contract.

## Finding status

- FIFO hang: **closed on tested Unix host**, with limits. `Lstat` rejects non-regular files and oversized files, Unix open uses nonblocking/no-follow, the opened descriptor is checked again, and reads are limited to 1 MiB. Real `CaptureError` calls returned promptly for FIFO, FIFO symlink, oversized-file symlink, directory and `/dev/null`; serialized frames had no source. A 10,000-iteration concurrent regular-file/FIFO swap probe returned without hanging, but did not prove the race was hit. Descriptor revalidation is confirmed by source. Non-Unix uses `os.Open`; equivalent swap safety was not verified there.
- Security-event raw IP: **accepted by decision**, not a finding. README and `SecurityContext` document it; security helpers gate capture on `Security.Capture`. The non-security event leak above is distinct and remains blocking.
- Feed state: **closed for prior repeated-test failure**. Store belongs to each Client; same-client loops share it and reserve capacity before callbacks. Per-client isolation and capacity/overlap tests pass twice under race. Stop cancels and waits for the feed loop; callbacks must cooperate. No comprehensive goroutine leak proof was performed.
- Prior P4 documentation list: comments added to listed declarations in this delta; no new complete AST audit was run.
- Earlier route, job, inventory and query findings were not re-audited beyond this delta; see review 2 for their scoped status.

## Checks

Environment: `GOCACHE=$HOME/code/decisions-laravel-go-wt/.gocache-laneB GOFLAGS=-mod=mod GOPROXY=off`. Counts include subtests as reported by Go JSON.

- `go vet ./...`: exit 0, no diagnostics.
- `go test -race -count=2 -json ./...`: exit 0; 443 test/subtest passes, 0 failures, 5 tested packages.
- `go test . -run '^$' -fuzz '^FuzzPrivacyWalk$' -fuzztime=10s -parallel=2`: exit 0; 168,381 executions, 101 new interesting inputs.
- `go build ./examples/...`: exit 0; two example packages.
- Temporary independent `TestReviewProbe`: exit 1; five file-case subtests passed, parent failed because the expected non-security IP suppression did not occur. Real Client/Fake showed raw request and log IPs in serialized batches. Temporary file removed.
- Temporary `TestReviewSwap`: exit 0; 1 test, 10,000 source reads during concurrent swaps. Temporary file removed.
- `git diff --check d9d2750..47811f4`: exit 0. Public delta hygiene sweep found no apparent credentials; matches were documentation and synthetic fixtures. No new endpoint, SQL/shell execution, upload, deserialization or permissions change was identified in the delta. Server tenant isolation is outside this client review.

No product code changed. The lead should obtain a fix and re-review the resulting exact tree; merge and push remain lead decisions.
