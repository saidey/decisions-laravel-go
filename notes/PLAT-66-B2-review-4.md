# PLAT-66 B2 narrow security re-check

Verdict: **MERGE/PUSH OK** for the scoped security criteria. Reviewed `47811f4..f94168bc85d8a854e6a3c0aeb19f97c563a46e95` against the P1 in review 3. Static review and local Go tests only, offline. The supplied application graph does not index this separate client library. This is not a complete pre-push review of the eventual main range; merge and push decisions remain with the lead.

## Active security issues

None confirmed in this scope.

## Finding status

- Review 3 P1, raw IP in non-security events: **closed** for the tested paths. Independent real Client/transport.Fake probes exercised log, exception and query events with `ip`, `ua`, `client_ip`, `user_agent` and `remote_addr` at the top level and in an array-nested map. All were masked and the documentation IP was absent from encoded records with capture on and off, including a custom field list containing `ip`.
- Request and security events: with capture enabled, valid IPv6 was present, including with `ip` in the application field list; with capture disabled, the IP was absent. This capture-on behavior is accepted PHP parity by the lead's decision. Invalid input was not exported raw.
- Nonblocking contract mismatch: `redact/redact.go:173` serializes invalid request/security `ip` as `[REDACTED]` rather than omitting the field, when capture is enabled. The requested probe expected omission and failed. This exposes no raw value in the tested cases and does not meet the supplied blocking severity rule. Consider omitting the field to match the specified contract.
- Earlier findings outside the stated delta were not re-audited.

## Checks

Environment: `GOCACHE=$HOME/code/decisions-laravel-go-wt/.gocache-laneB GOFLAGS=-mod=mod GOPROXY=off`. Go JSON counts include subtests.

- `go vet ./...`: exit 0, no diagnostics.
- `go test -race -count=2 -json ./...`: exit 0; 453 test/subtest passes, 0 failures, 5 tested packages.
- `go test . -run '^$' -fuzz '^FuzzPrivacyWalk$' -fuzztime=10s -parallel=2`: exit 0; 23,911 executions, 7 new interesting inputs.
- `go build ./examples/...`: exit 0; 2 example packages.
- Temporary independent `TestReview4Probe` with real Client/Fake: exit 1; 2 of 4 capture/custom combinations passed, 2 failed solely on invalid-IP field omission (4 assertions). Other requested masking, valid-IP and capture-off assertions passed. Temporary test removed.
- `git diff --check 47811f4..f94168b`: exit 0. Delta hygiene review found no apparent credentials; relevant matches were documentation and synthetic fixtures. No new endpoint, SQL/shell execution, upload, deserialization or permission changes were identified in the delta. Server tenant isolation is outside this client review.

No product code changed. No push or deployment was performed.
