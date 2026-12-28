# Security findings

Severity: critical, high, medium, low. Critical and high block a release until fixed or accepted by the owner in writing.

| ID | Severity | Finding | Task | Status |
|---|---|---|---|---|
| SEC-001 | medium | Encoded `?`, `#` and space are accepted, although some upstreams read them as delimiters | IGW-004 | open |
| SEC-002 | medium | Duties the path contract gives to later tasks are in no acceptance criteria | IGW-004, for IGW-005 and IGW-006 | open |
| SEC-003 | medium | Contract ignores headers that replace the path at the upstream | IGW-004, for IGW-006 | open |
| SEC-004 | low | `Debug` of `CanonicalPath` prints the path | IGW-004 | open |
| SEC-005 | low | Lints miss several panic sources and can be switched off locally | IGW-002 | open |
| SEC-006 | low | Unicode look-alikes of `.` and `/` are accepted and not listed as a gap | IGW-004 | open |
| SEC-007 | info | Contract is inexact about Pingora, and Pingora errors contain the query | IGW-004, for IGW-006 and IGW-008 | open |

## Review of IGW-002 and IGW-004, commit e1fd621, 2026-12-28

No critical or high finding. There is no router, policy engine or proxy yet, so none of these can be exploited today. The medium ones become bypasses if IGW-005 or IGW-006 is built without them.

Tests: `cargo test --release --manifest-path tests/security/Cargo.toml`. With `-- --ignored`, the tests for SEC-001, SEC-004 and SEC-006 run and fail until those are fixed. `cargo test --workspace` does not run this crate.

### SEC-001: encoded delimiters are accepted (medium)

- **Where:** rule 17 of `docs/architecture/path-normalisation.md`; `crates/gateway-core/src/path.rs` lines 63 to 69.
- **Exploit:** With a rule that denies `/admin` inside an allowed area, send `/admin%3Fx`. The policy engine sees a different path, `/admin%3Fx`. An upstream that decodes the path and then parses it again, for example in an internal rewrite or a second proxy, serves `/admin` with query `x`. `%23` works the same way. `%20` works where the upstream trims names or puts the decoded path into a new request line. The contract rejects `%25` for this same reason, and says it rejects a path that two servers could read differently.
- **Fix:** Reject `%3F` and `%23`. For `%20`, which is common in file names, reject it at least at the end of a segment. If the architect keeps any of them, list the risk under "Not covered" and get the owner's acceptance.

### SEC-002: handed-over duties are not tracked (medium)

- **Where:** `docs/architecture/path-normalisation.md`, "What the caller does" and "Not covered"; `docs/agentic/BACKLOG.md`, IGW-005 and IGW-006.
- **Exploit:** With a deny rule for `/admin`, send `/Admin` or `/admin/` to an upstream that ignores case or a trailing slash. The contract says IGW-005 and the policy phase "must handle this", but no acceptance criterion mentions it, so those tasks can pass without it. Also missing there: configured route paths must be canonical, rewritten paths are parsed again, the upstream gets the canonical path, and a rejection gives 400 without contacting an upstream. The contract does not mention suffix matching (`/admin.json`) or prefix matching at segment boundaries (`/admin` must not match `/administrator`).
- **Fix:** Add each duty as a testable criterion to IGW-005, IGW-006 or the policy task, and add the two missing cases to the contract.

### SEC-003: headers that replace the path (medium)

- **Where:** `docs/architecture/path-normalisation.md`, "What the caller does"; `docs/agentic/BACKLOG.md`, IGW-006, "forwarding and identity headers".
- **Exploit:** Send `GET /public` with `X-Original-URL: /admin` or `X-Rewrite-URL: /admin`. Policy allows `/public`, and an upstream framework that trusts the header serves `/admin`. `X-Forwarded-Prefix`, `X-Forwarded-Uri` and `X-HTTP-Method-Override` are similar. The spike showed that Pingora forwards client headers unchanged.
- **Fix:** State in the contract that these headers are removed at ingress, and name them in the IGW-006 criteria with a socket test.

### SEC-004: `Debug` prints the path (low)

- **Where:** `crates/gateway-core/src/path.rs` line 22, derived `Debug`.
- **Exploit:** Paths can carry secrets, such as `/reset/<token>`. Any `{:?}` of a struct that holds a `CanonicalPath` writes the token to logs. `PathRejection` is clean.
- **Fix:** Write `Debug` by hand and print only the length. Code that wants the path calls `as_str()`.

### SEC-005: lint gaps (low)

- **Where:** `Cargo.toml` lines 11 to 18.
- **Evidence:** The five constructs in the IGW-002 criteria fail clippy. These pass: `todo!()`, `unreachable!()`, `&text[1..]` on a `str`, `split_at`, `p + 1` on `u8` (wraps in release, panics in debug), division by a variable, and `unsafe` under `#[allow(unsafe_code)]`. A new crate without `[lints] workspace = true` gets no lints at all.
- **Exploit:** None in the current code. A later parser could panic or wrap on hostile input with all gates green.
- **Fix:** Use `unsafe_code = "forbid"`. Add `todo`, `unimplemented`, `unreachable`, `string_slice` and `arithmetic_side_effects`, and `overflow-checks = true` for release. Check in CI that every crate inherits the lints.

### SEC-006: Unicode look-alikes (low)

- **Where:** rule 19 and "Not covered" in the contract; `crates/gateway-core/src/path.rs`, `encoded_character_len`.
- **Exploit:** `/a/%EF%BC%8E%EF%BC%8E/b` (full-width dots), `/a/%E2%80%A5/b` and `/a%EF%BC%8Fadmin` (full-width slash) are accepted. An upstream that applies NFKC or a Windows best-fit conversion after its own checks sees `..` or `/`. The contract only mentions `é`.
- **Fix:** List it under "Not covered", or reject characters whose compatibility form contains `.`, `/`, `\`, `%` or `;`.

### SEC-007: contract and Pingora details (info)

- An empty target or `#x` reaches our code as `/`, not as an empty path. `/a?q#f` arrives as `/a?q`, so query bytes are not always unchanged. Router and upstream still agree.
- For a target it cannot parse, the Pingora error text contains the whole target, including the query. IGW-006 and IGW-008 must not log that text.
- `uri.path()` gives `/admin` for `http://h/admin`, while `raw_path()` gives the full target. Code that uses `uri.path()` would skip the `NotOriginForm` rejection.
