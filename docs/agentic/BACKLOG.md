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

- **Description:** `gateway-config`: versioned file with listeners, routes and static upstreams, compiled into an immutable snapshot. Design: `docs/architecture/configuration.md`.
- **Priority:** P1
- **Dependencies:** IGW-004, IGW-011
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - **File.** The example in `docs/architecture/configuration.md` loads. Each field has a test for its default, its lowest and highest value, and one step outside each bound
  - Unknown fields at every level, duplicate keys and tables, wrong types and missing fields are rejected with the right line and column, also with CRLF, a BOM and non-ASCII text before the error
  - `version = 2` together with an unknown field reports the version. With a syntax error or a duplicate key, that error is reported. A missing version is rejected
  - A file with three independent validation errors reports all three, sorted by position
  - Dangling upstream references, duplicate names and a `tls`/`plaintext` pair that is absent, both set or `false` are rejected
  - `load` accepts a file of 1 MiB and rejects one byte more without reading the rest. Invalid UTF-8 is an error
  - In a debug build, called from a thread with a 2 MiB stack, 80 nested inline tables with 79-part dotted keys return an error and do not abort. `compile` does not panic for arbitrary bytes (property test)
  - `compile` opens no file: a configuration naming certificate files that do not exist compiles
  - **Secrets.** With `private_key = "hunter2"`, a PEM block as `file`, `max_body_bytes = "hunter2"`, and `hunter2` as the value of an unknown field, on a line with a syntax error and after a duplicate key, neither `Display` nor `Debug` of the error contains the value
  - `Debug` of the snapshot does not contain the path of the private key
  - **Upstream addresses.** Every row of the address table is tested with the first and last address of each range and the neighbours outside it. Host names, `127.1:80`, `0177.0.0.1:80`, port 0 and IPv6 zones are rejected
  - `169.254.169.254` is rejected with `link-local` allowed and accepted with `metadata`. A class that does not fit the address is rejected
  - `tls` without `server_name`, with an empty one, with an IP address or with `_` in any label is rejected. `http2` without `tls` is rejected
  - **Hosts.** `API.Example.com`, `api.example.com.` and `api.example.com:8443` parse to `api.example.com`. In the file each is rejected and the error shows that form
  - Rejected hosts: empty, `a..b`, `a.b..`, `-a.b`, a label of 64 characters, a name of 254 bytes, `é.com`, `a%41.com`, `u@h`, `h:`, `h:65536`, `h:+80`, `127.1`, `0x7f.1`, `[::1`, `[fe80::1%2]`. `[2001:DB8:0:0::1]:443` gives `[2001:db8::1]`
  - Parsing the result of `CanonicalHost::parse` again gives the same result, and it never panics (property tests)
  - A route of one host is never returned for another, also when the path has no match on the requested host
  - **Paths.** A route path that is not canonical is rejected with the location and the canonical form, or the rejection reason
  - With only prefix `/admin`, `/admin`, `/admin/` and `/admin/x` match, `/administrator` and `/admin.json` do not. Exact `/admin` matches only `/admin`. A prefix ending in `/`, other than `/`, is rejected
  - The longest match wins, then exact over prefix. Any order of the routes in the file gives the same lookups
  - With prefix `/` and exact `/admin`: no route for `/Admin`, `/admin/`, `/admin.json` and `/ADMIN.json/`; `/administrator` gives `/`
  - With prefix `/` and exact `/admin/`: no route for `/admin`, `/Admin/` and `/admin.json`
  - With prefix `/` and exact `/`, `/orders` selects the prefix route
  - With exact and prefix `/orders`: `/orders` selects exact, `/orders/x` prefix, `/orders/` nothing. With only prefix `/orders`, all three select it
  - With exact `/a/` and exact `/a.`, `/a.` selects `/a.`
  - Two routes on one host whose paths differ only in case or a trailing slash are rejected, also exact against prefix, and the error names both lines. An exact and a prefix route with the identical path are accepted, and so are equal paths on different hosts
  - For random route sets, the lookup equals a separate brute-force version of the contract's definition (property test)
  - **Methods and upgrades.** A method the route does not list gives `MethodNotAllowed`, also when a wider route lists it. Without `methods`, exactly the seven defaults are accepted. `get`, `CONNECT`, `TRACE` and duplicates are rejected in the file
  - Two routes with the same path and different methods conflict
  - `upgrade` is off by default. `upgrade = true` is rejected without `GET` or with an `http2` upstream
  - **Headers.** `header_action` gives the path contract's result for every name in its lists 1 to 3, in any letter case and with `_` for `-`, including `X-Consumer-ID`, `X-Real-IP`, `True-Client-IP`, `Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `CF-Connecting-IP`, `CF-Connecting-IPv6`, `Fastly-Client-IP`, `X-Forwarded`, `Forwarded-For` and `Proxy` (SEC-018)
  - `allow = ["api_key"]` forwards `api_key` and `API_KEY`; without it, `api_key` is removed. Rejected in `allow`: `X_Forwarded_For`, `SCRIPT_NAME`, `X_HTTP_Method`, `content_length`, `Api-Key`, and any name also in `remove` or `reject`
  - Configured names in `reject` and `remove` work. `Host`, `Content-Length` and the other structural names are rejected in every list
  - **Snapshot.** Compiling the same bytes twice, in one process and in two, gives equal snapshots with equal `Debug` output
  - `cargo tree -e normal`: `gateway-core` shows only itself; `gateway-config` shows only `gateway-core`, `toml`, `serde` and their dependencies. `cargo audit` is clean
  - **Review round 1.** Every address in the design's metadata table is rejected without a class and with `link-local`, and accepted with `metadata` (SEC-016)
  - `[::ffff:0:169.254.169.254]:80`, `[::ffff:0:7f00:1]:80`, `[fd00::5efe:169.254.169.254]:80` and `[fd00::200:5efe:127.0.0.1]:80` are rejected with every class; `[fd00::1:5efe:7f00:1]:80` is accepted (SEC-017)
  - Rejected in `allow`: `x.forwarded.for`, `script.name`, `X-Forwarded.For`, `content.length`, `x.http.method`. `allow = ["api_key", "x.y"]` loads (SEC-019)
  - A configured header name with `*` is rejected in every list
  - The same name twice is rejected, in one list and across lists, also as `X-A` and `x.a`. The error is at the entry in `allow` if one is involved, otherwise at the second name in the file
  - `remove = ["X-Real-IP"]` loads. `reject = ["X-Forwarded-For"]` loads and gives `Reject`. `remove = ["X-HTTP-Method"]` is rejected
  - `request_total_ms` is 300000 by default, accepts 1000 and 86400000, and rejects 999 and 86400001. A value below another timeout loads
  - Listener addresses `224.0.0.1:80`, `239.255.255.255:80`, `240.0.0.1:80`, `255.255.255.255:80` and `[ff02::1]:80` are rejected; `223.255.255.255:80`, `0.0.0.0:80` and `[::]:80` are accepted
  - `max_header_bytes = 0x400` and `1_024` both give 1024
  - An array where a table is expected is a wrong type, for `limits`, `timeouts`, `headers`, `tls`, `private_key` and the entries of `listeners`, `upstreams` and `routes`
  - The tests for SEC-016 to SEC-019 in `tests/security` pass without `#[ignore]`
- **Security impact:** Fail closed on invalid configuration
- **Performance impact:** Runs outside the request path
- **Test requirements:** Unit and property tests with valid and invalid files
- **Status:** DONE
- **Evidence:** Branch `feat/igw-005-impl`, code at afa16e9. `docs/agentic/TEST_REPORT.md` (every criterion PASS), `docs/agentic/SECURITY_FINDINGS.md` (PASS; SEC-020 accepted by the owner on 2026-12-29), code review twice
- **Verified by:** qa and security

### IGW-006: Proxy skeleton and routing

- **Description:** `gateway-proxy`: one TLS or plaintext listener, routes from the snapshot, HTTP/1.1 upstream. Design: `docs/architecture/proxy.md`. This build faces trusted test traffic only until IGW-008, IGW-009 and IGW-012 to IGW-017 are done.
- **Priority:** P1
- **Dependencies:** IGW-005, IGW-007, IGW-011
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - **Start.** Wrong, missing or extra arguments give exit code 2, every other start failure gives 1. SIGTERM and SIGINT each end the process with 0 within 2 seconds, also with a request in flight
  - The gateway does not start with an invalid file, a missing or unreadable certificate or key, an empty certificate file, a certificate that does not fit the key, or an encrypted key. With an encrypted key it exits within 2 seconds without a prompt, also on a terminal
  - For each TLS failure the message names the setting and contains neither the path nor the content of the key
  - If the address is in use or not local, the gateway exits with 1 within 2 seconds
  - Each of these alone gives exit code 1, an error that names the setting and the task, no open port and no upstream contact: a route to an upstream with `tls` and `http1`; one with `tls` and `http2`; `upgrade = true`; each `limits` and `timeouts` field at a value other than its default; one name in each of `headers.reject`, `remove` and `allow` (SEC-021)
  - A file with several of these reports all of them
  - A file that writes every limit and timeout at its default starts. Each start prints the warning with the entries for IGW-008, IGW-012, IGW-013, IGW-015 and IGW-016, then `listening on <address>`. Each task removes its own entry (SEC-023)
  - **Routing**, with real sockets and a recording upstream. An unknown host, an unknown path and a near match give the same 404 apart from the date. A known path with another method gives 405, and `Allow` lists exactly the methods of the route. `get` counts as another method
  - These give 400: no `Host` (HTTP/1.1 and 1.0), an empty one, an invalid one, one with a user name, and two `Host` headers (equal or different). Over HTTP/2, differing `Host` and `:authority` give 400
  - Every example the path contract rejects gives 400 over HTTP/1.1, except the targets in its table "Pingora 0.9.1 changes some HTTP/1 targets", which give the result in that table. `http://h/a` (with equal and different `Host`) and `OPTIONS *` give 400. Over HTTP/2 a rejected path gives 400 or a stream reset
  - Whenever the answer in the three criteria above is not a success, the upstream sees no connection
  - `/%61dmin?x=%2e` reaches the upstream as `/admin?x=%2e` for HTTP/1.1 and HTTP/2 clients. `/a?` keeps its `?`
  - `Host: API.Example.com:8443` selects the route of `api.example.com`, also as `:authority`
  - In `crates/gateway-proxy/src`, `uri` is used only as `uri.authority()`. No public item names a Pingora type. No crate outside `gateway-proxy` receives a path other than as `CanonicalPath`
  - **Answers and connections.** Answers made by the gateway's own code have no body, `Content-Length: 0` and `Cache-Control: no-store`. They have no `Server`, and over HTTP/1.1 they have `Connection: close` and the connection closes
  - After a 404 to a `POST` with a body, a second request sent on that connection gets no answer and never reaches the upstream
  - After a successful HTTP/1.1 request with `Transfer-Encoding: chunked`, the answer has `Connection: close` and the connection closes. After one with `Content-Length`, the connection can be reused
  - h2c is off. On a plaintext listener, the HTTP/2 preface gives 400 and closes. `Upgrade: h2c` gives an ordinary HTTP/1.1 answer, and the upstream receives neither `Upgrade` nor `HTTP2-Settings`
  - Every route uses `H1UpgradePolicy::Deny` until IGW-017. No request reaches the upstream with an `Upgrade` header. If the upstream answers 101, the client gets 502: HTTP/1.1 with and without `Upgrade`, and HTTP/2
  - Over TLS, ALPN gives `h2` and `http/1.1`. TLS 1.1 is refused. The full certificate chain is sent
  - **Upstream failure.** A refused connection, a connection closed before the response header, and a broken response each give 502
  - An upstream that closes in the middle of a body does not give the client a complete response. Test with `Content-Length` and chunked: HTTP/1.1 closes without a valid end, HTTP/2 resets the stream
  - The upstream receives every request at most once. Test `GET`, `PUT` and `POST` on a reused connection that the upstream closes after reading the request. The client gets 502
  - **Output and dependencies.** With `RUST_LOG=trace`, send a query, an `Authorization` value, a malformed header, and a request that ends in 502. stdout and stderr then contain only the start messages
  - `Limits::default()` and `Timeouts::default()` equal the values of a file without those tables. `routes()` returns a route once per host. `has_configured_headers()` is true for a name in any one list and false otherwise
  - `pingora` is pinned to `=0.9.1`. `gateway-core` and `gateway-config` have no new dependency. `cargo audit` finds no vulnerability
  - **Review round 1.** A client uploads 24 MiB to an unknown path, and to an upstream that closes after the request head. Over plaintext and TLS, it sends everything without an error and gets the complete 404 or 502. A client that never stops sending is closed within 3 seconds after the answer (ADR-0006)
  - While the upstream works on a request that has been forwarded completely, a stray CRLF, a complete second request or 200 KB of other data arrives. The client gets the response of the first request, the upstream receives exactly one request, and the connection closes afterwards (ADR-0006)
  - A client that closes its sending side during a request gets no answer, and the upstream connection closes within 2 seconds
  - An HTTP/1.0 client never gets `Transfer-Encoding`. Without `Content-Length`, the response has `Connection: close` and ends when the connection closes (SEC-027)
  - Several `Cookie` fields reach the upstream as one, joined with `; ` in order, from HTTP/1.1 and HTTP/2 clients (SEC-026)
  - Every response header named in `Connection`, and always `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate` and `Upgrade`, is removed for HTTP/1.1 and HTTP/2 clients. If the upstream names `Content-Length` or `Transfer-Encoding`, the body still arrives unchanged (SEC-028)
  - The gateway does not start when a routed upstream is its own listener: same address and port, or a listener on `0.0.0.0` or `[::]` with `127.0.0.1`, `127.0.0.5` or another address of the machine. The same address with another port starts. The IPv6 case may be reported as not run if the machine has no IPv6 (SEC-025)
  - A named pipe or directory as certificate or key gives exit code 1 within 2 seconds. A key with mode 0666 is refused. With 0644 it starts with a warning, with 0600 and 0640 without one. No message contains the path of the key (SEC-029)
  - A panic prints only file and line, never its message
  - The tests for SEC-025 to SEC-028 and SEC-030 pass without `#[ignore]`
  - The lost answer to a large `PUT` that qa saw once is explained, or the paths that can cause it are closed and tested
  - **Review round 2.** After a 400, 404 or 405 to a request with a body, the gateway's side of the connection is gone within 3 seconds, checked by its open file descriptors. Over plaintext and TLS, with a client that stays silent and keeps its socket open after sending no body, a part of it, or all of it after the answer (ADR-0006)
  - An HTTP/1.0 client gets no interim response (100, 103), also with `Expect: 100-continue`. An HTTP/1.1 client still gets them (SEC-030)
  - With a listener on `0.0.0.0`, an upstream on a secondary address of the machine with the same port is refused. With `ip_nonlocal_bind = 1`, an upstream on an address the machine does not have starts. This needs a network namespace; without the right to create one, the test reports "not run" (SEC-025)
- **Security impact:** First network-facing code
- **Performance impact:** Baseline for later comparison
- **Test requirements:** Integration tests with real sockets and a recording upstream
- **Status:** REVIEW
- **Evidence:** Branch `feat/igw-006-proxy`, code at 0968b4c. `docs/agentic/TEST_REPORT.md` (every criterion PASS, IPv6 not run), `docs/agentic/SECURITY_FINDINGS.md` (PASS for trusted test traffic; SEC-025 rest in IGW-020, SEC-031 in IGW-016), code review after each round. ADR-0006 waits for the owner
- **Verified by:** qa and security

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
  - The logger drops every record that is not the gateway's own. It logs the reason for a 502 and the `NoRoute` kind. It uses a bounded queue and does no blocking write on the request path
  - The entry for logs in the start warning of IGW-006 is removed
  - A request that was answered and then discarded is logged with the status that was sent, not as a lost client
- **Security impact:** Data leakage
- **Performance impact:** Logging must not block requests
- **Test requirements:** Integration tests that search the log output
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-009: HTTP conformance suite

- **Description:** Raw-socket tests for the behaviour table in the Phase 0 assessment, run against the gateway.
- **Priority:** P1
- **Dependencies:** IGW-017
- **Assigned agent:** qa
- **Acceptance criteria:**
  - Every row of the table is a test with the gateway's required behaviour
  - The suite runs in CI and on each Pingora upgrade
  - Every case of ADR-0005 is a test, including HTTP/1.0 with `Transfer-Encoding` and HTTP/2 bodies that do not match `content-length`
  - A request hidden behind an ambiguous body never produces a second upstream request, whether it arrives in the same write or later
  - `to_h1_raw()` returns the header lines unchanged, and a raw CR in the request target appears as uppercase `%0D`; the suite fails if Pingora changes either
  - The early-response (with both upstream protocols), silent-client, `Connection` and upgrade cases of IGW-012 to IGW-017 run on every Pingora upgrade, including a request hidden behind an upgrade the upstream refuses
  - An upstream 101 to a request without `Upgrade`, requests repeated on a broken connection, and every row of the table "What Pingora does with host and target" in `docs/architecture/proxy.md` are tests
  - Parts of a response without `Content-Length` arrive within 200 ms of being sent
  - Extra bytes, half-close, `Expect: 100-continue` and invalid UTF-8 over HTTP/2 are tests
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

### IGW-012: Request head check

- **Description:** ADR-0005: check the raw request head before anything else and close connections that could be out of step.
- **Priority:** P1
- **Dependencies:** IGW-006
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - ADR-0005: each of these gives 400, closes the connection and never reaches the upstream, over TCP and TLS, as first and as second request, and when the head arrives in two writes: `Content-Length` with `Transfer-Encoding`, either of them more than once, `Content-Length: 3, 3` and `+3`, `gzip, chunked`, bare LF in the request line, a header line or the final empty line, bare CR in a header, in the path and in the query, `%0D` in the query without `%0A` after it. `/a?x=%0D%0Ay` is accepted
  - ADR-0005: after an HTTP/1.1 request with `Transfer-Encoding` the connection closes after the response, and a second request sent on it never reaches the upstream
  - ADR-0005: HTTP/2 with more than one `content-length` never reaches the upstream; identical ones give 400
  - Extra bytes after a request never become part of it. If they are read while it runs, they are not served. After a request with `Transfer-Encoding`, nothing more is served. A request that is read after an earlier response passes the head check like the first one (ADR-0006). No gateway code turns keep-alive back on, and the head check runs before routing and policy
  - ADR-0005: every response to an HTTP/1.1 request with `Transfer-Encoding` has `Connection: close`, including the gateway's own errors
  - The head check runs in front of the `Transfer-Encoding` close that IGW-006 already has
  - Its entry in the start warning is removed
- **Security impact:** Request smuggling
- **Performance impact:** Reads the raw head once per request
- **Test requirements:** Integration tests with real sockets and a recording upstream
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-013: Request header rules

- **Description:** Apply `header_action` at ingress and set the gateway's own forwarding headers.
- **Priority:** P1
- **Dependencies:** IGW-012
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - Client-sent forwarding and identity headers do not reach the upstream
  - `X-Original-URL`, `X_Original_URL`, `X-Rewrite-URL`, `X-Forwarded-Uri`, `X-Forwarded-Prefix`, `Forwarded`, `X-Envoy-Original-Path` and `X-Replaced-Path` from the client do not reach the upstream, in any letter case (SEC-003)
  - `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` give 400, also with `_` for `-`
  - `SCRIPT_NAME`, `Script-Name`, `PATH_INFO`, `Path-Info`, `REMOTE_USER`, `Remote-User` and an unknown `X_Test` do not reach the upstream, in any letter case (SEC-009)
  - `api_key` reaches the upstream only when configuration allows that name
  - `X-Real-IP` and every `X-Consumer-*` header from the client do not reach the upstream, also with `_` for `-`
  - SEC-014: when the client names a gateway-set header in `Connection`, an HTTP/1.1 upstream gets the gateway's value or the request gets 400
  - The `Host` sent upstream equals the host used for routing
  - `True-Client-IP`, `Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `CF-Connecting-IP`, `CF-Connecting-IPv6`, `Fastly-Client-IP`, `X-Forwarded`, `Forwarded-For` and `Proxy` from the client do not reach the upstream, in any letter case and with `_` for `-` (SEC-018)
  - Names in `headers.reject` give 400, and names in `headers.remove` do not reach the upstream. The start check of IGW-006 for `headers` is removed
  - `Host` goes upstream in its canonical form, also when the client changes case, adds a port or a trailing dot
  - Its entry in the start warning is removed
- **Security impact:** Identity spoofing, path override
- **Performance impact:** On the request path
- **Test requirements:** Integration tests with real sockets and a recording upstream
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-014: Upstream TLS and HTTP/2

- **Description:** Verified TLS to upstreams, with HTTP/1.1 or HTTP/2.
- **Priority:** P1
- **Dependencies:** IGW-013
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - Upstream certificates are verified: a wrong name, an unknown CA and an expired certificate each give 502 and the upstream sees no request
  - With `ca_file`, a certificate from a system CA is refused
  - SEC-014 holds for HTTP/2 upstreams
  - `/%61dmin?x=%2e` reaches HTTP/1.1 and HTTP/2 upstreams as `/admin?x=%2e`, from HTTP/1.1 and HTTP/2 clients
  - Every header criterion of IGW-013 also holds for an HTTP/2 upstream
  - An unreadable or invalid `ca_file` stops the start. The start check of IGW-006 for upstream `tls` is removed; `upgrade = true` still stops the start
- **Security impact:** Interception of upstream traffic
- **Performance impact:** Connection reuse decides the cost of TLS
- **Test requirements:** Integration tests with real sockets and a recording upstream
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-015: Early upstream responses

- **Description:** ADR-0005: an upstream response that arrives before the request body has ended.
- **Priority:** P1
- **Dependencies:** IGW-014
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - ADR-0005: when the upstream answers before the request body ends (`Content-Length` body, chunked body, 204, 304, `Content-Length: 0`, `HEAD`), the client gets the whole response, no byte sent afterwards reaches the upstream and the connection closes, within the configured time if the client sends nothing more
  - ADR-0005: a `Content-Length` request whose body was fully read keeps its connection reusable
  - ADR-0005: the early-response rules hold for HTTP/1.1 and HTTP/2 upstreams when the response ends on its header without `Content-Length`, ends with trailers (with and without `Content-Length`), ends with an empty body part, has all its `Content-Length` bytes but no end of stream yet, sends its last byte alone, ends when the upstream closes, or follows a 100 response; also for `HEAD`
  - ADR-0005: the response-complete module runs after every module that changes the response
  - ADR-0005: a client that goes silent after an early response is closed within the client read timeout
  - Its entry in the start warning is removed
  - After an early answer from the upstream, the gateway discards for at most 2 seconds as in ADR-0006. A client that uploads 24 MiB gets the whole answer without a send error. No discarded byte reaches the upstream
  - The whole close after an early answer takes at most 2 seconds, over TLS too, also with a silent client
- **Security impact:** Request smuggling
- **Performance impact:** Adds a module to every response
- **Test requirements:** Integration tests with real sockets and a recording upstream
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-016: Limits, timeouts and shutdown

- **Description:** Enforce the configured limits and timeouts. Two gaps in Pingora 0.9.1 need a probe first: `set_read_timeout` does nothing for HTTP/2, and the first request head is read with a fixed 60 seconds per read before any filter runs. Pingora 0.9.1 has no total request timeout either; probe how to enforce one first.
- **Priority:** P1
- **Dependencies:** IGW-015
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - Header, body and time limits, including `request_total_ms`, come from configuration and are enforced for HTTP/1.1 and HTTP/2, the body limit also for chunked bodies
  - In-flight requests finish on SIGTERM within the configured time
  - ADR-0005: the client read timeout is set for every request
  - A stalled HTTP/2 upload ends within the client read timeout
  - A client that sends its request head one byte at a time cannot hold a connection longer than a documented limit
  - With `request_total_ms = 1000` and the other timeouts at their defaults, each of these ends within 2 seconds for HTTP/1.1 and HTTP/2 clients and upstreams, and the upstream connection or stream is cancelled: a silent upstream; an upstream that sends one byte every 100 ms; a client that uploads one byte every 100 ms; a client that stops reading the response
  - When the total time ends before a response header was sent, the client gets 504. After that, an HTTP/1.1 connection closes without a valid end of the body, and an HTTP/2 stream is reset
  - The total time starts again for each request on a reused connection, and idle time between requests does not count
  - Each `limits` and `timeouts` field has a test with a value other than its default, for HTTP/1.1 and HTTP/2 where it applies. The start check of IGW-006 is removed only for fields with such a test, and stays for `upgrade_idle_ms` (SEC-023)
  - The time for the TLS handshake with a client has a documented limit; Pingora's own is a fixed 60 seconds
  - Its entry in the start warning is removed
  - A documented limit for client connections. The gateway refuses to start if the limit for file descriptors does not leave room for it plus upstream connections (SEC-024)
  - With idle clients at that limit, established connections are still served. New ones are served again once idle ones time out. Connections in the discard phase count towards the limit
  - A documented limit for HTTP/2 streams per connection
  - `client_keepalive_s` closes an idle HTTP/2 connection. Half of a second request head is closed within the limit for the head
  - A timeout while connecting, or before the response header, gives 504
  - SIGQUIT behaves like SIGTERM. SIGHUP does not end the process
  - A client sends a complete request and a line break, then closes, while the upstream stays silent. The upstream connection closes within `upstream_read_ms`. With an upstream that sends one byte every 100 ms, it closes within `request_total_ms`. Until then the client connection counts towards the limit. The test for SEC-031 is adapted to these limits and passes without `#[ignore]`
  - A client that stops reading cannot delay the gateway's own answers or the close without a limit: after large unread responses on the connection, a request that gets 404 ends within a documented time, over plaintext and TLS
- **Security impact:** Denial of service
- **Performance impact:** On the request path
- **Test requirements:** Integration tests with real sockets and a recording upstream
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-017: Upgrades and WebSocket

- **Description:** ADR-0005: upgrades only on routes that allow them.
- **Priority:** P1
- **Dependencies:** IGW-016
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - ADR-0005: on a route without upgrades the upstream receives no `Upgrade` header, an ordinary body still arrives, and a 101 from the upstream gives the client 502
  - ADR-0005: on a route with upgrades, `Upgrade` with `Transfer-Encoding` or a `Content-Length` other than 0 gives 400, closes and never reaches the upstream; a normal WebSocket handshake works; `Upgrade: h2c` is not forwarded
  - ADR-0005: a WebSocket tunnel carries data both ways with the response-complete module active
  - ADR-0005: a tunnel uses `upgrade_idle_ms` for reads from client and upstream; a WebSocket client that is silent for longer than the normal timeout stays connected
  - A tunnel lives longer than `request_total_ms`; a handshake without an answer ends at it
  - The start check of IGW-006 for `upgrade` and `upgrade_idle_ms` is removed
  - A 101 reaches the client only when the route allows upgrades and the client asked for one
- **Security impact:** Hidden requests behind a refused upgrade
- **Performance impact:** Long-lived connections
- **Test requirements:** Integration tests with real sockets and a recording upstream
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-018: Trusted proxies

- **Description:** Accept client address headers only from configured proxy networks. Spec section 3.1; until then the gateway always uses the address of the connection.
- **Priority:** P2
- **Dependencies:** IGW-013
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - A client address header from an address outside the configured networks has no effect
  - From a trusted proxy, the client address is the last entry not added by a trusted proxy
  - The default is to trust nobody
- **Security impact:** Spoofed client addresses would bypass IP rules
- **Performance impact:** On the request path
- **Test requirements:** Integration tests with real sockets
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-019: Response header rules

- **Description:** Headers of the upstream that should not reach the client.
- **Priority:** P2
- **Dependencies:** IGW-013
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - `Server` and `Alt-Svc` of the upstream do not reach the client, unless configuration allows it
  - A 204 has no `Content-Length`
  - Configured response headers can be removed
- **Security impact:** Reveals upstream software
- **Performance impact:** On the request path
- **Test requirements:** Integration tests with real sockets
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending

### IGW-020: Loops through other proxies

- **Description:** IGW-006 refuses an upstream that is the gateway itself, but not a loop through a second proxy.
- **Priority:** P2
- **Dependencies:** IGW-013
- **Assigned agent:** rust-backend
- **Acceptance criteria:**
  - A request that passes the same gateway twice through another proxy is refused with a documented status
  - Two different gateways in a row still work
  - With `ip_nonlocal_bind = 1` and a wildcard listener, an upstream on a secondary address of the machine does not loop (SEC-025)
- **Security impact:** Denial of service
- **Performance impact:** On the request path
- **Test requirements:** Integration tests with real sockets
- **Status:** TODO
- **Evidence:** none
- **Verified by:** pending
