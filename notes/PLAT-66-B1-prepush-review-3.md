# PLAT-66 B1 pre-push review 3

Verdict: **BLOCK**. Security Engineer review is required for the P1 privacy finding before publication. Reviewed `8170f48d3df20fa0d548a2ecd2d2c94693b33881`, including fixes since review 2 and a hygiene sweep of that delta. This note is the only review change. Review was static and local Go execution only, including loopback test servers; no external network, push, deployment, or product-code changes.

## Findings

- **P1 — `privacy.go:170` — Payload exclusions can be bypassed by equivalent request paths.** Laravel `Request::is` matches the URL-decoded `path()` after trimming both ends, with root represented by `/`. The code removes only leading slashes and does not URL-decode. With payload capture enabled and pattern `bank/transfer`, independent `Record`/`Flush` probes exported the payload for `/bank/transfer/`, `/bank%2Ftransfer`, and `/bank/tr%61nsfer`; with pattern `/`, root `/` also exported its payload. An empty pattern incorrectly excludes root. This can disclose payloads explicitly excluded by an operator. Implement Laravel's path normalization and raw URL decoding before exact or wildcard matching, preserve its root and pattern semantics, and add end-to-end tests for each case, including case sensitivity and leading slashes in patterns. **Security Engineer required.**
- No additional P2, P3 or P4 finding was established in this review. The depth and size limits remain intentional limits, not a guarantee that all finite input is accepted.

## Earlier findings

- Review 2 P1 request-path exclusion: **open**; the matching domain changed to request paths, but the normalization bypass above remains.
- Review 2 P2 cyclic input: **resolved for tested cases**. Root and nested pointer/interface cycles, self-referential maps and slices returned promptly and were dropped. An eight-level finite nesting, an eight-level shared DAG and a slice containing 1,000 references to a shared map were accepted; the last took approximately 1.3 ms on this run. These examples do not prove all adversarial inputs are bounded.
- Review 2 P4 exported documentation: **resolved by the stated AST inventory**, which found no missing comments. Comment quality was not assessed by the inventory.
- Original default scrubbing, cache/session key, URL query, SQL binding and credential-format findings: **remain resolved for the tested examples**. Independent synthetic recording probes checked message and nested context, empty-key session masking, outgoing query values, omitted default SQL bindings and `%#v` formatting; the existing suite additionally covers transport and nested client formatting and enabled binding masking. The exclusion flaw above keeps the broader per-type privacy finding open.
- Original response bounds: **remain resolved for the reviewed and tested oversized plain and gzip response paths**; exact-limit behavior was not independently probed. Original bounded input: **resolved for the tested oversized, custom-marshaler and cycle cases**, subject to the limits above.

## Verification

- `GOCACHE=<local-cache> GOPROXY=off go vet ./...` — exit 0; no diagnostics, four packages.
- `GOCACHE=<local-cache> GOPROXY=off go test -race -count=3 -json ./...` — exit 0; 438 test/subtest pass events, zero failures and four package passes. Counts include repetitions and subtests; tests use local loopback `httptest` servers.
- `GOCACHE=<local-cache> GOPROXY=off go run <external-path-and-cycle-probe>` — exit 0; nine path cases, four cyclic cases, three finite/shared input cases and one formatting check. Five path cases differed from the specified Laravel behavior, including four payload disclosures; leading-slash pattern, case-sensitive matching, wildcard and ordinary exact matching behaved as expected in the sampled cases. Cycle calls returned in under 2 microseconds in that run.
- `GOCACHE=<local-cache> GOPROXY=off go run <external-regression-probe>` — exit 0; five synthetic privacy/format checks passed. These examples do not establish privacy for every input.
- `GOCACHE=<local-cache> GOPROXY=off go run <external-go-ast-audit> -- <repo>` — exit 0; nine non-test Go files and zero undocumented exported declarations or named struct fields. Embedded fields excluded. An initial invocation erroneously inspected zero files due to argument handling; the corrected run produced the reported count.
- `git diff --check b7a71d5^ HEAD` — exit 0. Reviewed the six-file fix/documentation delta and searched it for credential markers, assignments, URL and email shapes; the sole match was synthetic test data. This is not proof of absence of secrets. Earlier review covered the initial public tree.
