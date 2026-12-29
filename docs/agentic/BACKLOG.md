# Backlog

One entry per task, all fields required, checked by `.claude/hooks/check_tasks.py`. Statuses: TODO, IN_PROGRESS, REVIEW, BLOCKED, FAILED, DONE. Later phases are split into tasks when they are next.

### IGW-001: Phase 0 assessment

- **Description:** Technology, risk and architecture assessment for a new repository. Spec section 21.
- **Priority:** P0
- **Dependencies:** none
- **Assigned agent:** orchestrator
- **Acceptance criteria:**
  - The 13 outputs of spec section 21 are covered
  - Protocol claims are backed by a runnable spike
  - Owner has decided on ADR-0001 to ADR-0004
- **Security impact:** Sets the security baseline
- **Performance impact:** none
- **Test requirements:** Spike in `spikes/pingora-protocol`
- **Status:** DONE
- **Evidence:** `docs/architecture/phase-0-assessment.md`, `spikes/pingora-protocol/result.txt`
- **Verified by:** owner, 2026-12-29

### IGW-002: Workspace skeleton

- **Description:** Cargo workspace with `gateway-core` only, pinned toolchain and shared lints. Other crates arrive with their first feature. ADR-0004.
- **Priority:** P0
- **Dependencies:** IGW-001
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - In a clean clone these exit 0: `cargo build --workspace --locked`, `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`
  - `rustc --version` in the repository prints 1.100.1, and `cargo metadata --no-deps` lists only `gateway-core` with edition 2024
  - Adding an `unsafe` block, `.unwrap()`, `.expect()`, `x[0]` or `panic!()` to non-test code, one at a time, fails clippy each time
  - `cargo tree -p gateway-core -e normal` shows only `gateway-core`
  - Lints also reject `todo!`, `unimplemented!`, `unreachable!`, string slicing, `split_at` and an `allow` without a reason; `unsafe_code` is `forbid`; release builds keep overflow checks (SEC-005)
- **Security impact:** Lints prevent panics on request paths
- **Performance impact:** none
- **Test requirements:** Commands above, run by qa from a clean clone
- **Status:** DONE
- **Evidence:** Branch `feat/igw-002-004-impl`, code at a2599df with the QA tests committed after it. `docs/agentic/TEST_REPORT.md`: build, fmt, clippy and test pass from a clean clone
- **Verified by:** qa and security

### IGW-003: CI quality gates for Rust

- **Description:** Run the gates of spec section 17.3 that apply to Rust, plus secret scanning and licence policy.
- **Priority:** P0
- **Dependencies:** IGW-002
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - A pull request with a formatting error, a clippy warning, a failing test or a known-vulnerable dependency fails, each shown once
  - Actions are pinned by commit SHA and the token is read-only
  - CI fails if a package under `crates/` lacks `[lints] workspace = true`, shown with a broken branch
  - CI runs `cargo test --release --manifest-path tests/security/Cargo.toml`
  - `cargo audit` covers the root, fuzz and `tests/security` lock files
- **Security impact:** Supply chain and secret leakage
- **Performance impact:** none
- **Test requirements:** Four deliberately broken branches
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-004: Canonical path normalisation

- **Description:** Pure function in `gateway-core` that returns one canonical path or a rejection. Spec section 3.2.
- **Priority:** P0
- **Dependencies:** IGW-002
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - Every example in the 27 rules of `docs/architecture/path-normalisation.md` is a unit test asserting the exact output or rejection
  - Boundaries: 8192 bytes accepted and 8193 gives `TooLong`; `/a/../%zz` gives `DotSegment`, `/..%2fa` gives `EncodedSlash`, `/%C3%zz` gives `InvalidUtf8`
  - Property tests cover the 4 guarantees, with a generator that mixes path fragments and random bytes, and paired inputs that decode to the same bytes
  - No panic for arbitrary bytes from 0 to 64 KiB
  - Canonical input is borrowed: `as_str().as_ptr()` equals the input pointer
  - `split_target`: `/a` gives no query, `/a?` an empty query, `/a?b?c` gives `b?c`, query bytes unchanged
  - `Debug` and `Display` of a rejection contain no input bytes
  - The fuzz target asserts the guarantees and runs 60 seconds with `-max_len=9000` without a crash
  - `Debug` of `CanonicalPath` shows only the length (SEC-004)
  - The documented fuzz command uses a committed dictionary
- **Security impact:** Prevents policy bypass through path confusion
- **Performance impact:** On the request path; already canonical input should not allocate
- **Test requirements:** Unit tests, property tests, a fuzz target
- **Status:** DONE
- **Evidence:** Branch `feat/igw-002-004-impl`, code at a2599df. `docs/agentic/TEST_REPORT.md` (every criterion PASS), `docs/agentic/SECURITY_FINDINGS.md` (PASS, SEC-010 accepted by the owner on 2026-12-29; SEC-011 found in code review moves to IGW-011)
- **Verified by:** qa and security

### IGW-005: Configuration schema and validation

- **Description:** `gateway-config`: versioned file with listeners, routes and static upstreams, compiled into an immutable snapshot.
- **Priority:** P1
- **Dependencies:** IGW-004, IGW-011
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - Unknown fields, dangling references and conflicting routes are rejected with the location
  - The same file always gives an identical snapshot
  - Secrets are references, never values, and `Debug` output contains none
  - A route path that is not canonical is rejected; the error shows the location and the canonical form, or the rejection reason
  - With only a prefix route, prefix `/admin` matches `/admin`, `/admin/` and `/admin/x`, but not `/administrator` or `/admin.json`. Exact `/admin` matches only `/admin`. A prefix ending in `/`, other than `/` itself, is rejected
  - The longest match wins, then exact over prefix, whatever the order in the file
  - With prefix `/` and exact `/admin`, the lookup returns no route for `/Admin`, `/admin/`, `/admin.json` and `/ADMIN.json/`, and returns `/` for `/administrator`
  - Two routes on one host whose paths differ only in case or a trailing slash are rejected, also when one is exact and the other a prefix. An exact and a prefix route with the identical path are accepted
  - With prefix `/` and exact `/admin/`, the lookup returns no route for `/admin`, `/Admin/` and `/admin.json`
  - With prefix `/` and exact `/`, `/orders` selects the prefix route
  - Routes have an upgrade setting that is off by default
  - With exact and prefix `/orders`, `/orders` selects the exact route, `/orders/x` the prefix route, and `/orders/` returns no route. With only prefix `/orders`, all three select it
- **Security impact:** Fail closed on invalid configuration
- **Performance impact:** Runs outside the request path
- **Test requirements:** Unit tests with valid and invalid files
- **Status:** IN_PROGRESS
- **Evidence:** none
- **Verified by:** pending

### IGW-006: Minimal proxy with safe defaults

- **Description:** `gateway-proxy`: one listener, routes from the snapshot, static upstream. Spec section 3.1.
- **Priority:** P1
- **Dependencies:** IGW-005, IGW-007, IGW-011
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - Unmatched routes give 404 and never reach an upstream
  - Client-sent forwarding and identity headers do not reach the upstream
  - HTTP/1.1 without `Host` gives 400
  - Header, body and time limits come from configuration and are enforced
  - Upstream certificates are verified, and h2c is off by default
  - In-flight requests finish on SIGTERM within the configured time
  - Real sockets with a recording upstream: every rejected path gives 400 and the upstream sees no connection, including `http://h/admin`, `OPTIONS *` and Pingora's changed targets listed in the path contract
  - `/%61dmin?x=%2e` reaches the upstream as `/admin?x=%2e` over HTTP/1.1 and HTTP/2
  - A rewritten path is parsed again; a rejected result gives 500 and no upstream contact
  - `X-Original-URL`, `X_Original_URL`, `X-Rewrite-URL`, `X-Forwarded-Uri`, `X-Forwarded-Prefix`, `Forwarded`, `X-Envoy-Original-Path` and `X-Replaced-Path` from the client do not reach the upstream, in any letter case (SEC-003)
  - `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` give 400, also with `_` for `-`
  - No crate outside `gateway-proxy` receives a path other than as `CanonicalPath`, and `uri.path()` is not used for decisions
  - `SCRIPT_NAME`, `Script-Name`, `PATH_INFO`, `Path-Info`, `REMOTE_USER`, `Remote-User` and an unknown `X_Test` do not reach the upstream, in any letter case (SEC-009)
  - `api_key` reaches the upstream only when configuration allows that name. Allowing a name equal to a removed, rejected or gateway-set header, with `_` equal to `-`, fails validation
  - ADR-0005: each of these gives 400, closes the connection and never reaches the upstream, over TCP and TLS, as first and as second request, and when the head arrives in two writes: `Content-Length` with `Transfer-Encoding`, either of them more than once, `Content-Length: 3, 3` and `+3`, `gzip, chunked`, bare LF in the request line, a header line or the final empty line, bare CR in a header, in the path and in the query, `%0D` in the query without `%0A` after it. `/a?x=%0D%0Ay` is accepted
  - ADR-0005: after an HTTP/1.1 request with `Transfer-Encoding` the connection closes after the response, and a second request sent on it never reaches the upstream
  - ADR-0005: HTTP/2 with more than one `content-length` never reaches the upstream; identical ones give 400
  - Pipelining is off, no gateway code turns keep-alive back on, and the framing check runs before routing and policy
  - ADR-0005: when the upstream answers before the request body ends (`Content-Length` body, chunked body, 204, 304, `Content-Length: 0`, `HEAD`), the client gets the whole response, no byte sent afterwards reaches the upstream and the connection closes, within the configured time if the client sends nothing more
  - ADR-0005: every response to an HTTP/1.1 request with `Transfer-Encoding` has `Connection: close`, including the gateway's own errors. A `Content-Length` request whose body was fully read keeps its connection reusable
  - SEC-014: when the client names a gateway-set identity or forwarding header in `Connection`, the upstream gets the gateway's value or the request gets 400, with HTTP/1.1 and HTTP/2 upstreams
  - ADR-0005: on a route without upgrades the upstream receives no `Upgrade` header, an ordinary body still arrives, and a 101 from the upstream gives the client 502
  - ADR-0005: on a route with upgrades, `Upgrade` with `Transfer-Encoding` or a `Content-Length` other than 0 gives 400, closes and never reaches the upstream; a normal WebSocket handshake works; `Upgrade: h2c` is not forwarded
  - ADR-0005: the early-response rules hold for HTTP/1.1 and HTTP/2 upstreams when the response ends on its header without `Content-Length`, ends with trailers (with and without `Content-Length`), ends with an empty body part, has all its `Content-Length` bytes but no end of stream yet, sends its last byte alone, ends when the upstream closes, or follows a 100 response; also for `HEAD`
  - ADR-0005: a WebSocket tunnel still carries data both ways with the response-complete module active, and that module runs after every module that changes the response
  - ADR-0005: the client read timeout comes from configuration and is set for every request; a client that goes silent after an early response is closed within it. An upgraded connection gets its own, longer timeout, and a WebSocket client that is silent for longer than the normal timeout stays connected
- **Security impact:** First network-facing code
- **Performance impact:** Baseline for later comparison
- **Test requirements:** Integration tests with real sockets
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-007: Decide how to reject ambiguous framing

- **Description:** Pingora 0.9.1 removes `Content-Length` when `Transfer-Encoding` is present before any filter runs. Compare an upstream change, a patched fork, a check on the raw bytes and accepting the rewrite.
- **Priority:** P0
- **Dependencies:** IGW-001
- **Assigned agent:** architect
- **Acceptance criteria:**
  - Each option is tried in code or ruled out with a source reference
  - An ADR recommends one and covers bare LF as well
  - The owner has decided
- **Security impact:** Request smuggling
- **Performance impact:** Depends on the option
- **Test requirements:** Raw-socket probe extended from the spike
- **Status:** DONE
- **Evidence:** `docs/architecture/adr/0005-ambiguous-framing.md`; every option run with raw sockets or ruled out from source. Accepted by the owner on 2026-12-29
- **Verified by:** security

### IGW-008: Structured logs and health endpoints

- **Description:** JSON logs with request ID, plus liveness and readiness on a separate listener.
- **Priority:** P2
- **Dependencies:** IGW-006
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - Authorization, cookies and query values never appear in logs, shown by test
  - Readiness fails when no valid snapshot is loaded
  - Health output reveals no versions or upstream addresses
  - After a request with a malformed header, an `Authorization` value and a query, none of these values appears in the logs at any level, including Pingora's own messages and requests answered with 400 (SEC-007)
- **Security impact:** Data leakage
- **Performance impact:** Logging must not block requests
- **Test requirements:** Integration tests that search the log output
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-009: HTTP conformance suite

- **Description:** Raw-socket tests for the behaviour table in the Phase 0 assessment, run against the gateway.
- **Priority:** P1
- **Dependencies:** IGW-006
- **Assigned agent:** qa
- **Acceptance criteria:**
  - Every row of the table is a test with the gateway's required behaviour
  - The suite runs in CI and on each Pingora upgrade
  - Every case of ADR-0005 is a test, including HTTP/1.0 with `Transfer-Encoding` and HTTP/2 bodies that do not match `content-length`
  - A request hidden behind an ambiguous body never produces a second upstream request, whether it arrives in the same write or later
  - `to_h1_raw()` returns the header lines unchanged, and a raw CR in the request target appears as uppercase `%0D`; the suite fails if Pingora changes either
  - The early-response (with both upstream protocols), silent-client, `Connection` and upgrade cases of IGW-006 run on every Pingora upgrade, including a request hidden behind an upgrade the upstream refuses
- **Security impact:** Guards against regressions in a dependency
- **Performance impact:** none
- **Test requirements:** The suite itself; security reviews coverage
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-010: Policy matching on path variants

- **Description:** Path conditions in the policy engine, so that spelling variants of a path cannot avoid a deny. Phase 4, recorded now because of SEC-002.
- **Priority:** P1
- **Dependencies:** IGW-005
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - A deny condition on `/admin` also denies `/Admin`, `/admin/` and `/admin.json`, but not `/administrator`. A deny on prefix `/admin` also denies `/Admin/x`
  - An allow condition on `/admin` does not allow any of those variants
  - Property, for each single condition that reduces access (a deny, an extra requirement, a negated condition in an allow): if it matches a canonical path, it also matches every canonical variant made by changing ASCII case, by adding or removing one trailing `/`, or by appending `.json` to a path that does not end in `/`. No other rule is considered
  - Property, for the decision: if a deny condition matches the path and no exception of that same deny matches it exactly or by prefix, the result is deny, whatever allow rules exist
  - With a deny on exact `/admin` and an allow on prefix `/`, `/Admin`, `/admin/` and `/admin.json` are denied
  - The policy engine takes a `CanonicalPath`, not a string
  - Every exact or prefix match is also a near match
  - A deny on exact `/admin/` also denies `/admin`, `/Admin` and `/admin.json`. A deny on prefix `/` denies every path
  - With "deny everything except exact `/public`", `/public` passes; `/Public`, `/public/` and `/public.json` stay denied
  - "Allow except `/admin`" does not allow `/Admin`, `/admin/` or `/admin.json`
- **Security impact:** Prevents policy bypass at upstreams that ignore case, a trailing slash or a suffix
- **Performance impact:** On the request path
- **Test requirements:** Unit and property tests
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-011: Close the matching and header gaps in the path contract

- **Description:** Fix SEC-011 (converters that drop invisible characters or turn more characters into slashes can still produce `..` and `/`), SEC-008 (near match misses paths ending in `/`, and exceptions to a deny are undefined) and SEC-009 (`SCRIPT_NAME` and similar headers are not removed) in `docs/architecture/path-normalisation.md`, change the parser to match, then carry the result into IGW-005, IGW-006 and IGW-010.
- **Priority:** P0
- **Dependencies:** IGW-004
- **Assigned agent:** architect for the contract, rust-backend for the parser
- **Acceptance criteria:**
  - A deny on `/admin/` also covers `/admin`, and a deny on prefix `/` covers every path
  - The contract says how an exception to a deny matches, and `/Public` does not pass an exception for `/public`
  - `Script-Name`, `Path-Info`, `Remote-User` and headers with `_` in their name are covered by the ingress rule
  - The ignored SEC-008 test in `tests/security` passes against the revised contract
  - Every non-ASCII Unicode character is tested inside, first and last in a segment; `parse` rejects exactly the 104 characters of rule 27 as `LookalikeCharacter` when they stand inside a segment
  - For every accepted character, the output of `iconv -t ASCII//TRANSLIT` in the `C` and `C.UTF-8` locales and NFKC contain no `/`, `\`, `%`, `;` or `#`. A `?` appears only where glibc has no conversion
  - All segments of up to 5 parts, with one part per kind of converter output, are tested. No accepted one becomes `.` or `..` after `iconv`, after NFKC, or after deleting all non-ASCII characters
  - Every new example row is a unit test
  - The owner has decided on the `?` that glibc writes for characters it cannot convert
- **Security impact:** Prevents policy bypass in the router and policy engine
- **Performance impact:** Small, in the rejection check
- **Test requirements:** The model in `tests/security`, reviewed by security
- **Status:** DONE
- **Evidence:** Parser at 99d4aef, contract at 19fcac8, `docs/agentic/TEST_REPORT.md` (technical criteria PASS), `docs/agentic/SECURITY_FINDINGS.md` (PASS, SEC-012 accepted by the owner on 2026-12-29)
- **Verified by:** qa and security
