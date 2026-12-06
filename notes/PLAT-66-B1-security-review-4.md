# PLAT-66 B1 security recheck 4

Verdict: **PUSH OK** for this narrow check. Reviewed `8dd3dbd..2fbe3d9` at tree `2fbe3d9f64ab26327d4ae5fcc8c5ff7a32d1aa36` against the three findings in review 3. This is not a full re-audit or a merge approval. Synthetic inputs, local tests and a fake transport only; no external network.

## Active security issues

None confirmed in this scope.

## Prior finding status

- **P2 cache prefix: closed for tested paths.** `CacheKey` hashes the complete key and returns only 12 hexadecimal HMAC characters, or the marker with an empty app key. Independent `Record`/`Flush` fake-transport probes covered `short-id:metadata`, `user:42`, a 40-character ID and a session-store key; no readable input part was exported. The one production caller is `privacy.go:223`; other occurrences are the function and tests. This intentional behavior differs from PHP.
- **P3 wire RawMessage: closed for tested cases.** The wire-field decoder checks the byte budget before decoding and uses `UseNumber`; a sensitive key and secret-shaped value were redacted, a top-level string was scrubbed, a large integer remained exact, invalid JSON became a marker, and oversized/deep input dropped. User `[]byte` and a distinct user-defined RawMessage type remained opaque; a panicking user marshaler was not called. No plaintext or base64 synthetic secret appeared. This is bounded evidence, not exhaustive coverage.
- **P3 numeric/time fidelity: partially closed.** Checked-in fake-transport test preserves int64, uint64 and `json.Number` precision and formats `time.Time` as RFC3339Nano. The walker uses reflection and the standard library time method on exactly `time.Time`; it does not invoke user-provided methods. Integer event timestamps still regress as described below.

## Other findings

- **P3 — `privacy.go:189`, `client.go:135` — Integer `at` and security `ts` values are replaced with the current time.** An independent `Record`/`Flush` probe supplied integer 123 and 456; both exported as the current timestamp because the client accepts only `float64` after the walker now preserves integers. This affects event chronology, not a demonstrated disclosure or host failure. Accept supported numeric timestamp types without overwriting nonzero values.
- **P3 — `privacy.go:57` — Direct `json.Number` values bypass the walker's byte budget.** Unlike strings and wire RawMessage bytes, their length is not charged before the redactor marshals them; a synthetic 10-million-digit number was processed and then dropped by the encoded-size limit. This defeats the intended early work bound, although this probe did not crash or hang the host. Charge the number's length against the budget before returning it, and test oversized direct numbers.

## Checks

- `GOCACHE=<laneA cache> GOPROXY=off go vet ./...` — exit 0, no diagnostics.
- `GOCACHE=<laneA cache> GOPROXY=off go test -race -count=2 -json ./...` — exit 0; 342 test/subtest pass events, 60 distinct top-level test names, 4 package passes, 0 failures and 0 skips.
- `GOCACHE=<laneA cache> GOPROXY=off go test -run='^$' -fuzz=FuzzPrivacyWalk -fuzztime=20s .` — exit 0; 1 fuzz target, 2,001,383 executions, 189 new interesting inputs.
- Two independent local `go run` fake-transport probes — exit 0 each; cases above, including empty app key, byte aliases, invalid, oversized and deeply nested JSON, primitive timestamps and oversized direct `json.Number`.
- `grep -rn CacheKey --include='*.go' .` and static review of walker and redactor; `git diff --check 8dd3dbd 2fbe3d9` — exit 0. No live endpoint, credentials, production system or unrelated security surface was examined.
