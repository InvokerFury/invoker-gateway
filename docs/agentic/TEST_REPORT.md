# Test report

Newest first. Each entry: task ID, commit SHA, environment, commands, counts, result per acceptance criterion, defects.

## 2027-01-02: IGW-006, third round

- **Commit:** `0968b4c791c2557600616668b70f7296e19d1ece` plus the changes in `crates/gateway-proxy/tests/blackbox/`, not yet committed
- **Result:** PASS, on condition that security removes the `#[ignore]` attribute for SEC-030 in `tests/security/tests/proxy.rs`. No product defects.
- **Environment:** as in the first round, no IPv6. Network namespaces can be created, so those tests ran.

Commands:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked                               # once, at the end
cargo test --locked --manifest-path tests/security/Cargo.toml --test proxy
cargo test --locked --manifest-path tests/security/Cargo.toml --test proxy -- --ignored
python3 .claude/hooks/check_tasks.py
```

Counts: 271 passed, 0 failed, 4 ignored (three converter tests of IGW-011, not run, and a helper that another test starts). `blackbox` has 78 of them, 4 new, and passed 3 more times with three runs at once. `tests/security`, file `proxy.rs`: 13 passed; of the 2 ignored ones SEC-030 passes and SEC-031 fails, as expected until IGW-016. fmt, clippy and the task check exit 0. `cargo audit` was not run again, because no dependency changed since the second round.

| New or changed criterion | Result |
|---|---|
| After a 400, 404 or 405 to a request with a body, the descriptor is gone within 3 seconds with a silent client | PASS, plaintext and TLS, `Content-Length` and chunked, with no body, a part, all of it after the answer and all of it before. Also after a 502, and after answers that need no discard |
| No interim responses for HTTP/1.0 | PASS for 100 and 103, with and without `Expect`, plaintext and TLS. HTTP/1.1 gets both, also as the next request on the same connection |
| Secondary address refused, `ip_nonlocal_bind = 1` starts | PASS in a network namespace. With the setting on, the primary address and `127.0.0.5` are still refused |
| Extra bytes during a request that was forwarded completely | PASS |
| Tests for SEC-025 to SEC-028 and SEC-030 | PASS. SEC-030 still has the attribute in this commit |

Also checked: complete answers over TLS end with the closing message, for own answers, 24 MiB downloads, chunked requests and HTTP/1.0. Keep-alive works: 200 requests on one connection, plaintext and TLS. The criteria of the earlier rounds pass again.

Tests can fail: 7 deliberate faults in the new rules, one at a time in a scratch copy. All were caught.

VERDICT: PASS

## 2027-01-02: IGW-006, second round

- **Commit:** `90b3c6314bd9c5d7387ed306b5f6f24fd722f02a` plus the changes in `crates/gateway-proxy/tests/blackbox/`, not yet committed
- **Result:** PASS, on condition that security removes the four `#[ignore]` attributes (SEC-025 to SEC-028) in `tests/security/tests/proxy.rs`. No product defect against a criterion. The open failure of the first round is explained, see below.
- **Environment:** as in the first round. The machine has no IPv6.

Commands:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked                               # once, at the end
cargo test --locked --manifest-path tests/security/Cargo.toml --test proxy
cargo test --locked --manifest-path tests/security/Cargo.toml --test proxy -- --ignored
cargo audit
python3 .claude/hooks/check_tasks.py
```

Counts: 264 passed, 0 failed, 4 ignored (three converter tests of IGW-011, not run, and a helper that another test starts). `blackbox` has 74 of them, 12 new. `tests/security`, file `proxy.rs`: 7 passed, and the 4 ignored ones pass too. fmt, clippy and the task check exit 0. `cargo audit`: 0 vulnerabilities, the 3 known unmaintained warnings.

| Criterion from "Review round 1" on | Result |
|---|---|
| 24 MiB upload gets the whole 404 or 502 without a send error | PASS, plaintext and TLS, also 400, 405 and a refused connection, 3 runs each. Also with curl over HTTP/1.1 and HTTP/2, 15 runs each |
| A client that never stops is closed within 3 seconds | PASS, fast and slow senders. It has at least 1.5 seconds to finish |
| Extra bytes during a request | PASS, 6 kinds, in the same write or later, after `GET` and `POST`. One upstream request each, then the connection closes |
| A client that closes its sending side | PASS, no answer, and the upstream connection closes within 2 seconds |
| HTTP/1.0 never gets `Transfer-Encoding` | PASS, also for `HEAD`, 204 and `Connection: keep-alive` |
| Cookies are joined | PASS, HTTP/1.1 and HTTP/2. Other repeated headers stay apart |
| Response headers for one connection | PASS, 8 forms, HTTP/1.1 and HTTP/2 |
| The gateway as its own upstream | PASS for IPv4, also with the address of the machine. IPv6 **not run**, which the criterion allows |
| Named pipe, directory, key permissions | PASS, 9 modes, also through a symbolic link. No path in any message |
| A panic prints only file and line | PASS |
| Tests for SEC-025 to SEC-028 | PASS with `--ignored`. The attributes are still in this commit |
| The lost answer | PASS, explained below |

The criteria of the first round were run again and pass, including the one that was not verified.

**The lost answer came from the test client.** Linux interrupts a read on a socket with a timeout even without a signal handler. rust-openssl does not repeat such a read, it ends the TLS session. The client then read again on the dead session and took the error for a closed connection. Evidence, for the same test:

| Client | Interrupted from outside | Failed runs |
|---|---|---|
| Of the first round | no | 0 of 3 |
| Of the first round | yes (`SIGSTOP`, `SIGCONT`) | 9 of 12, 6 of them with "closed without a response" like the original failure |
| Repeats interrupted calls below OpenSSL | yes, 327 times | 0 of 12 |
| The same, gateway also stopped and continued | yes, 878 times | 0 of 12 |

It also happens without help: 2 interruptions in 12 normal runs of the suite, three at a time. The original failure kept no error text, so this is not proof for that one run, but the cause, the message and the rate fit.

Changes in the tests: the client repeats interrupted calls, and a port stays locked against other runs of the suite. 12 full runs, three at a time, passed after that.

Tests can fail: 18 deliberate faults in the new rules, one at a time in a scratch copy. All were caught.

ADR-0006 still has the status "Proposed".

VERDICT: PASS

## 2026-12-29: IGW-006

- **Commit:** `0b3767c36e0dc5dd8b57397f9f64d647dbcde7aa` plus the new folder `crates/gateway-proxy/tests/blackbox/`, not yet committed
- **Result:** FAIL, for one reason: a lost answer that is not explained, see "Open failure". Every other criterion passes.
- **Environment:** Ubuntu 24.04.5, Linux 6.18.44, 4 cores, 15 GiB, rustc 1.100.1, OpenSSL 3.0.13, cargo-audit installed for this run. Debug build, run as root, loopback only.

Commands:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked                               # once, at the end
cargo test -p gateway-proxy --locked --test blackbox          # while working
cargo audit
python3 .claude/hooks/check_tasks.py
```

Counts: 238 passed, 0 failed, 3 ignored (converter tests of IGW-011, not run). `blackbox` has 62 of them, the implementer's `gateway` 38. fmt, clippy and the task check exit 0. `cargo audit`: 0 vulnerabilities in 224 packages, 3 unmaintained warnings (`chrono`, `derivative`, `unsafe-libyaml`).

`blackbox` starts the real binary and has its own HTTP/1 client, HTTP/2 frame client, upstream and certificates.

| Criterion | Result |
|---|---|
| Exit codes; SIGTERM and SIGINT within 2 seconds | PASS, also during an upload, a download nobody reads, half a request head, half a TLS handshake, open HTTP/2 streams and repeated signals |
| No start with an invalid file, certificate or key; encrypted key without a prompt | PASS, also with an empty passphrase and on a terminal. A file without read permission was not tested, because the tests run as root; a missing file and a directory were |
| TLS messages name the setting, not the path or content of the key | PASS |
| Address in use or not local | PASS |
| Each setting that is not enforced stops the start | PASS, every field one below and one above its default. The port was already taken, so the refusal comes before the bind |
| Several of them are reported together | PASS |
| Written defaults start, with the warning | PASS |
| 404, 405 and `Allow` | PASS, 48 combinations of host, path and method give the same 404 apart from the date |
| `Host` errors give 400 | PASS, 25 forms with HTTP/1.1 and 1.0; HTTP/2 |
| Rejected paths | PASS, every example of the contract over HTTP/1.1 and HTTP/2 |
| No upstream contact for these answers | PASS |
| Canonical target, `?` kept | PASS, 27 targets over both protocols |
| Case and port of the host | PASS |
| `uri.authority()` only, no public Pingora type, `CanonicalPath` only | PASS, by reading the source |
| Form of the gateway's own answers | PASS |
| Nothing after a 404 to a `POST` is a request | PASS, also after 400 and 405, 8 kinds of body each |
| Chunked request closes, `Content-Length` keeps the connection | First half PASS. Second half **NOT VERIFIED**: passes in every other test, but see "Open failure" |
| h2c is off | PASS |
| No `Upgrade` upstream, 101 gives 502 | PASS, 9 forms of `Upgrade`; HTTP/2 |
| ALPN, TLS versions, chain | PASS. A client that can use TLS 1.1 gets the alert `protocol version` |
| 502 for upstream failures | PASS, 14 broken answers |
| A cut body is never complete | PASS |
| At most one attempt | PASS, 6 methods, with a close, a reset and half an answer |
| No output with `RUST_LOG=trace` | PASS, HTTP/1.1, TLS and HTTP/2 |
| Defaults, `routes()`, `has_configured_headers()` | PASS |
| Pin, no new dependency, audit | PASS |

Also tested, without a criterion: requests sent byte by byte, 200 requests on one connection, `HEAD`, 204 and 304, 24 MiB in both directions, `Expect: 100-continue`, memory with peers that do not read, 32 clients at once with some leaving early, extra bytes after a response, running out of file descriptors, restart on the same port. No response reached another client.

Tests can fail: 24 deliberate faults, one at a time in a scratch copy. 23 were caught. Removing `check_private_key` changes nothing that can be seen, because setting the key already fails if it does not fit.

### Open failure

Explained in the second round above: it came from the test client.

`large_uploads_and_downloads_arrive_unchanged` failed 3 times in about 205 runs. The one message kept: after a complete `PUT` of 24 MiB with `Content-Length`, the connection closed without any answer. Expected: 200, or at least 502. It is not known whether it was plaintext or TLS. The other two came during the deliberate faults, in faults that do not touch this, and their message was not kept.

It did not come back in 731 later runs, nor in about 10000 uploads of the same size from another client, over plaintext and TLS and under load. Ruled out: lack of memory (no process killed, no TCP abort for memory). A 502 lost because the upload was unread did not happen over plaintext, and was not tested over TLS. The client of that version reported a reset and a normal close in the same way, so a reset is possible. All three failures came before the port fix below, but 117 later runs with the old port code did not show them. So it can be the test, the machine or the gateway. The test now prints how the connection ended.

A second cause of random failures was in the new tests and is fixed: another test could take the port before the gateway did. Since then 157 full runs passed. The implementer's tests passed 10 of 10 runs with 12 busy loops on 4 cores.

### Questions for the architect

1. A client that closes its sending side after a complete request, as `nc -N` does, gets no answer, not even 502: 0 of 80. To repeat: send `GET / HTTP/1.1` with a valid `Host`, call `shutdown(SHUT_WR)`, read. Pingora does this by default (`abort_on_close`). Is it wanted?
2. Small parts of a response with `Content-Length` are held back, with the header, until about 1.5 KB are there or the response ends. A 4-byte body sent over 1.2 seconds arrived in one piece at the end. Is that acceptable for slow responses?
3. A signal in the first 12 ms, before the handlers are installed, ends the process by the signal and not with code 0. SIGHUP, SIGQUIT and SIGUSR1 always do. The design names only SIGTERM and SIGINT.
4. After `Expect: 100-continue`, if the upstream sends the 100 before the body, the answer has `Connection: close` although the request has `Content-Length`.

VERDICT: FAIL

## 2026-12-29: IGW-005, final

- **Commit:** `6eb6bfb5e445ca85123625616dadeeac4bba6af7` plus the updated `crates/gateway-config/tests/contract.rs`, not yet committed. The version of that file in the commit has the oracle of the first round and fails, so commit the update with it.
- **Result:** PASS for every criterion. No product defects. The condition of the second round is met: the tests for SEC-016 to SEC-019 have no `#[ignore]` any more.
- **Environment:** as in the first round.

Commands, each run once:

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked --manifest-path tests/security/Cargo.toml --test configuration -- --include-ignored
```

Counts: 134 passed, 0 failed, 3 ignored (converter tests of IGW-011, not run). `contract.rs` has 45 of them. `tests/security`, file `configuration.rs`: 18 passed. fmt and clippy exit 0. `cargo audit` and `cargo tree` were not run again.

| Changed since the second round | Result |
|---|---|
| `169.254.169.252` is `metadata` | PASS, with all 8 sets of classes and each single bit changed |
| `CF-Connecting-IP`, `CF-Connecting-IPv6`, `Fastly-Client-IP`, `X-Forwarded`, `Forwarded-For` are removed and cannot be allowed | PASS, in any case, with `_` for `-`, and with other separators in the file |
| Listener in `224.0.0.0/3` written as `::ffff:0:0/96` | PASS, both ends. `[::ffff:223.255.255.255]` is accepted |

Tests can fail: 7 deliberate faults in a scratch copy, one per new address, name and rule. All were caught.

The test for SEC-022 passes too, but still has `#[ignore]`, and `SECURITY_FINDINGS.md` lists the finding as open. Both belong to security. No `proptest-regressions` file is in the worktree.

## 2026-12-29: IGW-005, second round

- **Commit:** `6cc1f2659b1e1d98ba918de464a2e3e05584f0d6` plus the updated `crates/gateway-config/tests/contract.rs`, not yet committed
- **Result:** PASS, on condition that security removes the four `#[ignore]` attributes in `tests/security/tests/configuration.rs`. No product defects.
- **Environment:** as in the first round.

Commands:

```sh
cargo test --workspace --locked                      # once; contract.rs again after one more test was added
cargo test --locked --manifest-path tests/security/Cargo.toml --test configuration -- --include-ignored
cargo fmt --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo tree -p gateway-core -e normal --locked --offline
cargo tree -p gateway-config -e normal --locked --offline
cargo audit
```

Counts: the workspace run had 133 passed, 0 failed, 3 ignored (converter tests of IGW-011, not run). `contract.rs` had 44 tests in it and now has 45, all passing. `tests/security`, file `configuration.rs`: 13 passed. The other gates exit 0.

| New or changed criterion | Result |
|---|---|
| `version = 2` with a syntax error or a duplicate key gives that error | PASS |
| `server_name` with `_` in any label | PASS |
| Built-in lists with the five new names | PASS |
| Metadata table (SEC-016) | PASS, all 12 addresses with all 8 sets of classes, and with each single bit changed |
| IPv4-translated and ISATAP (SEC-017) | PASS, also the groups next to `0:5efe` and `200:5efe` |
| `allow` with other separators (SEC-019) | PASS, random mixes of `-` `_` `.` `~` `!` in every built-in name, for all three lists |
| `*` in every list | PASS |
| Names twice, position of the error | PASS, every pair of lists in both orders in the file |
| Repeating a built-in name | PASS. For every accepted name `header_action` does what the file says |
| `request_total_ms` | PASS |
| Listener ranges | PASS, both ends and neighbours |
| `0x400`, `1_024` | PASS, also binary, octal and `+1024` |
| Array where a table is expected | PASS, all nine places, with the position |
| Tests for SEC-016 to SEC-019 | PASS with `--include-ignored`. The `#[ignore]` attributes are still in this commit |

The criteria of the first round were run again and pass. The five questions of the first round are decided in the design, and the code matches: `*` is rejected, repeated names are errors, a file that does not parse gives the syntax error, all integer spellings are accepted, and multicast listeners are rejected.

Tests can fail: 24 deliberate faults in the changed code only, one at a time in a scratch copy. 23 were caught at once. The other ignored one group of `fd00:c1::a9fe:a9fe`; `single_addresses_are_exact` was added and catches it.

Two notes for the architect, neither a defect:

1. The code also rejects a listener on multicast or reserved IPv4 written as IPv6, such as `[::ffff:224.0.0.1]:80`. This is stricter than the design, which does not mention it. Found by reading the code, not covered by a QA test.
2. `remove = ["x.http.method"]` is rejected with "this header is always rejected with 400". A request with that exact spelling is removed, not rejected. The strict comparison explains the error, but its text is not accurate for this spelling.

## 2026-12-29: IGW-005

- **Commit:** `876c789918fdff85bd500b4ca96887570ce34b43` plus the new `crates/gateway-config/tests/contract.rs`, not yet committed
- **Result:** PASS for every criterion. No product defects. Five questions for the architect, see below.
- **Environment:** Linux 6.18 x86_64, 4 cores, rustc 1.100.1, debug build, cargo-audit from outside the repository.

Commands:

```sh
cargo test -p gateway-config --test contract --locked --offline   # 3 times
cargo test --workspace --locked                                   # once, at the end
cargo fmt --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo tree -p gateway-core -e normal --locked --offline
cargo tree -p gateway-config -e normal --locked --offline
cargo audit
```

Counts for the workspace: 120 passed, 0 failed, 3 ignored (the converter tests of IGW-011, not run here). `gateway-config`: 49 tests of the implementer and 37 QA tests. `gateway-core`: 21 unit and 13 QA tests. The other gates exit 0.

`contract.rs` has its own oracles for hosts, the address table, routing with conflicts, and header names.

| Criterion | Result |
|---|---|
| Example loads; default, bounds and one step outside for each field | PASS. The example is loaded by the implementer's test. Also negative, wrapping, float, text and date values |
| Unknown, duplicate, wrong type, missing: line and column, with CRLF, BOM, non-ASCII | PASS, at every level and in inline tables, dotted keys and lists |
| `version = 2` with an unknown field; missing version | PASS, also when the version is the last line |
| Independent errors, sorted by position | PASS, 5 errors with the tables in another order. Of 151 errors the first 100 in the file are reported |
| Dangling upstream, duplicate names, `tls`/`plaintext` pair | PASS. Duplicate names by the implementer's tests and a probe |
| `load`: 1 MiB, one byte more, invalid UTF-8 | PASS. `/dev/zero` returns, so the rest is not read |
| 80 inline tables with 79-part keys on a 2 MiB stack; no panic | PASS, also 200 by 200, with `version = 2`, and 1,000,000 open brackets |
| `compile` opens no file | PASS, with files that do not exist |
| Secrets not in `Display` or `Debug` of errors | PASS, 35 files, through `compile` and `load` |
| `Debug` of the snapshot hides the key path | PASS |
| Address table, formats | PASS, both ends and neighbours of all 19 ranges and random addresses, each with all 8 sets of allowed classes. Zone `%0` is rejected too |
| `169.254.169.254`, class that does not fit | PASS |
| `server_name`, `http2` without `tls` | PASS |
| Hosts: three spellings, in the file the error shows the form | PASS |
| Rejected hosts, IPv6 form | PASS |
| `CanonicalHost::parse` twice, never panics | PASS, equal to the oracle |
| Routes of one host never returned for another | PASS |
| Route path not canonical | PASS |
| Prefix and exact `/admin`, prefix ending in `/` | PASS |
| Longest wins, then exact; order in the file | PASS |
| The four sets of near-match examples | PASS |
| Exact `/a/` and `/a.` | PASS, also exact `/A/` and `/a.`, where the near match sorts first |
| Conflicts name both lines; identical path and other hosts accepted | PASS, and random files are rejected exactly when the oracle finds a conflict |
| Lookup equals a brute-force search | PASS |
| Methods, defaults, `MethodNotAllowed` | PASS |
| Same path with different methods conflicts | PASS |
| `upgrade` | PASS |
| `header_action`, built-in lists | PASS, every ASCII character inside a name |
| `allow` | PASS |
| `reject`, `remove`, structural names | PASS |
| Same bytes, equal snapshots and `Debug` | PASS, in 16 threads and in two processes |
| `cargo tree`, `cargo audit` | PASS |

Tests can fail: 50 deliberate faults in a scratch copy, one at a time. `contract.rs` caught 49. It missed three more at first, and the cases for them were added. The one left prints `toml`'s own syntax message, which contained no value in any file tried.

Also checked: under `ulimit -v 14000` the parser thread cannot start, and `compile` returns an error. Hostile files of 1 MiB took at most 0.4 seconds.

Questions for the architect, where the design is silent:

1. **`remove = ["X-Internal-*"]` is accepted, but `*` is only a character of the name.** `X-Internal-Foo` is still forwarded. `*` is legal in an HTTP token, but the design itself writes `X-Consumer-*`, so an operator can expect a wildcard and get no protection and no error. Suggestion: reject `*` in configured names.
2. **Names that are already built in are accepted silently.** `remove = ["X-HTTP-Method"]` has no effect, the header still gives 400. `reject = ["X-Forwarded-For"]` works, and every request through a proxy then gets 400. The same name in `reject` and `remove`, or twice in one list, is accepted too.
3. **`version = 2` with a syntax error or a duplicate key gives that error, not the version.** This follows from "file, size check, parse, version", but a file in a newer format could use newer TOML syntax.
4. **Other integer spellings are accepted:** `version = 0x1`, `max_header_bytes = 0x400`, `1_0`. A leading zero is a syntax error.
5. **A multicast listener address is accepted,** for example `224.0.0.1:80`. It would be noticed only when the gateway binds the port.

Upstream failures, timeouts and cancellation do not apply: this crate makes no connections.

## 2026-12-29: IGW-011, parser part, second round

- **Commit:** `99d4aef1436418eb5162a096cbb59f4152fafe99` plus the updated `crates/gateway-core/tests/path_contract.rs`, not yet committed
- **Result:** PASS for every parser criterion, on condition that the updated test file is committed. No open defects. The owner's decision on `?` (SEC-012) is still open, so the task is not complete.
- **History:** the first round at `f903efe` failed because U+00BF `¿` was accepted although glibc has an explicit conversion of it to `?`. Rule 27, the parser, the unit test and the fuzz target now have it.
- **Environment:** Linux 6.18 x86_64, 4 cores, rustc 1.100.1 (nightly-2026-12-20 for fuzzing only), glibc 2.39 `iconv` and `localedef`, Python with Unicode 15.1.
- **Out of scope:** the matching and header criteria, which security checks.

Commands:

```sh
# clean clone at the commit, without and with the updated test file
cargo build --workspace --locked
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked                      # with the file: also in the worktree, debug and --release
cargo audit                                          # root, fuzz and tests/security lock files
# converters: needs iconv, localedef with /usr/share/i18n/locales, python3; takes 2 seconds
cargo test --release --locked -p gateway-core --test path_contract -- --ignored
# from crates/gateway-core
cargo +nightly-2026-12-20 fuzz run parse_path -- -dict=fuzz/parse_path.dict -max_len=9000 -max_total_time=60
```

Counts with the updated file: 13 unit tests and 13 QA tests passed, 0 failed, the same in all three runs. The 3 QA converter tests, ignored by default, pass on request. The commit alone fails `cargo test`, because its QA file still expects 103 characters (`every_unicode_scalar_encoded`). The other three gates pass without the updated file.

| Parser criterion | Result |
|---|---|
| Every non-ASCII character inside, first and last; exactly the 104 characters of rule 27 give `LookalikeCharacter` inside a segment | PASS, also alone and next to dots. The list is read from the contract text |
| `iconv` in `C` and `C.UTF-8`, and NFKC, give no `/` `\` `%` `;` `#` | PASS for all 1,111,800 accepted characters |
| `?` only where glibc has no conversion | PASS. `C.UTF-8`: recompiled with `~` for missing characters, no accepted character gives `?`. `C`: its built-in table has 6 entries that contain `?`, all in rule 27 |
| All segments of up to 5 parts, one part per kind of converter output; none becomes `.` or `..` | PASS, 18 parts, about 2 million segments, 383,863 accepted, converted with `iconv` in both locales, with NFKC and by deletion |
| Every new example row is a unit test | PASS, 10 rows of rules 27 and 28, no new rows since the first round |
| Owner has decided on the `?` | NOT VERIFIED, SEC-012 says "open, owner decides" |

Also checked:

- **U+0374, U+0375 and U+0387 belong in rule 27.** With `LC_ALL=C`, `iconv` turns them into `#`, `` #` `` and `;`. The note in the first round that they had no visible reason was wrong: that check used only compiled `*.UTF-8` locales, not the built-in `C` locale.
- All 352 compiled locales again, with a script outside the repository: no accepted character gives a structural character in the 345 that transliterate.
- The `C` table was read once with a small C program outside the repository, through `nl_langinfo` and the `_NL_CTYPE_TRANSLIT_*` items of `langinfo.h`. The tests do not repeat this step.
- Fuzzing: 679,103 runs without a crash, 43 dictionary entries.
- Tests can fail: 4 faults around the change (U+00BF, U+0374 or U+0387 accepted, U+00C0 rejected) each turned unit and QA tests red. For the three accepted ones a converter test also went red on `iconv` output alone. The 12 faults of the first round were not repeated.

Note: `tests/security` still has 2 failing tests, `matches_oracle_for_every_character` and `matches_oracle_for_every_encoded_sequence`. Its look-alike list ends at U+00BE instead of U+00BF (`path_confusion.rs`, line 31). This belongs to security.

## 2026-12-28: IGW-002 and IGW-004

- **Commit:** `a2599df4eee7f95cd968df79cae665f412cf7672` plus the updated `crates/gateway-core/tests/path_contract.rs`, not yet committed. Replaces the entry for `e1fd621`, which passed against the 24-rule contract.
- **Result:** IGW-002 PASS, IGW-004 PASS, both on condition that the updated test file is committed. No product defects.
- **Environment:** Linux 6.18 x86_64, 4 cores, rustc 1.100.1 (nightly-2026-12-20 for fuzzing only), cargo-fuzz and cargo-audit from outside the repository. Clean clones shared the machine's cargo cache.

**The commit alone is red.** It contains the QA test file for the old contract: clippy exits 101 with 3 errors, and `cargo test` exits 101 with 6 of the 11 QA tests failing. Both exit 0 in the same clone with the updated file. To reproduce, run the clippy and test commands below in a clean clone of the commit.

Commands:

```sh
# clean clone at the commit, without and with the updated test file
cargo build --workspace --locked
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo metadata --no-deps --format-version 1 --locked
cargo tree -p gateway-core -e normal --locked
cargo audit                                          # root, fuzz and tests/security lock files
cargo test --release --locked --manifest-path tests/security/Cargo.toml -- --include-ignored
# worktree with the updated test file
cargo test --workspace --locked                      # 3 times, then once with --release
# from crates/gateway-core
cargo +nightly-2026-12-20 fuzz run parse_path -- -dict=fuzz/parse_path.dict -max_len=9000 -max_total_time=60
```

Counts: 13 unit tests and 12 QA tests, 25 passed, 0 failed, 0 ignored, the same in all four runs.

| IGW-002 criterion | Result |
|---|---|
| Four commands exit 0 in a clean clone | PASS with the updated test file, FAIL without it (see above) |
| rustc 1.100.1, only `gateway-core`, edition 2024 | PASS |
| `unsafe`, `.unwrap()`, `.expect()`, `x[0]`, `panic!()` each fail clippy | PASS, each by its own lint; a harmless function added the same way passes |
| `cargo tree` shows only `gateway-core` | PASS |
| `todo!`, `unimplemented!`, `unreachable!`, string slicing, `split_at`, `allow` without a reason | PASS, each by its own lint; `split_at` tried on slices and strings |
| `unsafe_code` is `forbid` | PASS, `#[allow(unsafe_code, reason = "...")]` gives E0453 |
| Release builds keep overflow checks | PASS, `255u8 + n` panics in a release build and wraps to 0 with the setting off |

| IGW-004 criterion | Result |
|---|---|
| Every example of the 27 rules is a unit test | PASS, matched by script against `documented_examples` (rules 1 and 21 by eye), and repeated in `rule_table` |
| Length and order boundaries | PASS |
| Property tests cover the 4 guarantees, mixed generator, paired inputs | PASS, and the results match an independent oracle: all sequences of up to 4 out of 22 fragments, all byte pairs, 20,000 random paths, and every encoded non-ASCII character inside and at the edges of a segment |
| No panic from 0 to 64 KiB | PASS, every length with two buffers |
| Canonical input is borrowed | PASS, up to 8192 bytes |
| `split_target` | PASS |
| Rejection text has no input bytes | PASS, constant per reason for all 16 reasons |
| Fuzz target asserts the guarantees, 60 seconds without a crash | PASS, 1,126,012 runs |
| `Debug` of `CanonicalPath` shows only the length | PASS; there is also no `Display` |
| The documented fuzz command uses a committed dictionary | PASS, 35 entries loaded |

The first 52 characters of rule 27 match a separate computation of NFKC forms with Unicode 15.1.

Tests can fail: 19 deliberate faults in a scratch clone, one at a time. The QA tests caught all 19 (one, an added `Display`, by refusing to compile), and every QA test went red at least once. The unit tests caught 17. They missed a panic at exactly 40,000 bytes and the added `Display`. The documented fuzz command found all 3 faults tried on it, including the encoded-dot fault it missed at `e1fd621`.

Notes, not product defects:

1. **`tests/security` is out of date.** Its 3 tests that are not ignored all fail, because its oracle still accepts `%3F` and whitespace at the edge of a segment. Of the 3 ignored ones, SEC-004 and SEC-006 now pass, and SEC-001 fails only on `/admin%20x`, which the contract accepts and lists under "Not covered". IGW-003 will run this crate in CI, so it needs updating first.
2. **`split_at_mut` is not covered by the lints.** It panics out of range like `split_at`, and passes clippy. The criterion names only `split_at`.

Upstream failures, timeouts, cancellation and restart do not apply: the code is a pure function without I/O or shared state.
