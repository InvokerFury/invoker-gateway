# Security findings

Severity: critical, high, medium, low. Critical and high block a release until fixed or accepted by the owner in writing.

| ID | Severity | Finding | Task | Status |
|---|---|---|---|---|
| SEC-001 | medium | Encoded `?`, `#` and space are accepted, although some upstreams read them as delimiters | IGW-004 | closed at a2599df, rest moved to SEC-010 |
| SEC-002 | medium | Duties the path contract gives to later tasks are in no acceptance criteria | IGW-004, for IGW-005 and IGW-006 | closed at a2599df, see SEC-008 |
| SEC-003 | medium | Contract ignores headers that replace the path at the upstream | IGW-004, for IGW-006 | closed at a2599df, see SEC-009 |
| SEC-004 | low | `Debug` of `CanonicalPath` prints the path | IGW-004 | closed at a2599df |
| SEC-005 | low | Lints miss several panic sources and can be switched off locally | IGW-002 | closed at a2599df |
| SEC-006 | low | Unicode look-alikes of `.` and `/` are accepted and not listed as a gap | IGW-004 | closed at a2599df, rest moved to SEC-010 |
| SEC-007 | info | Contract is inexact about Pingora, and Pingora errors contain the query | IGW-004, for IGW-006 and IGW-008 | closed at a2599df |
| SEC-008 | medium | Near match misses paths that end in `/`, so a deny on `/` or `/admin/` can be avoided | IGW-004, for IGW-005 and IGW-010 | closed at f903efe |
| SEC-009 | medium | `SCRIPT_NAME` from the client changes the path at gunicorn and is not in the header list | IGW-004, for IGW-006 | closed at f903efe, see SEC-014 |
| SEC-010 | low | Kept risk: whitespace inside a segment, and Unicode conversions beyond rule 27 | IGW-004 | accepted by the owner on 2026-12-29, except SEC-011 |
| SEC-011 | medium | glibc `iconv` transliteration still turns accepted paths into `..` or `/`: it drops U+200B, U+2060 and U+FEFF, and maps characters such as U+29F8 to a slash. Found in code review | IGW-011 | closed at f903efe, rest moved to SEC-012 |
| SEC-012 | low | Kept risk: converters write `?` for characters they cannot convert | IGW-011 | accepted by the owner on 2026-12-29 |
| SEC-013 | medium | ADR-0005: closing after the response does not end a request body that is still open | IGW-007, for IGW-006 and IGW-009 | closed at 19fcac8, design only |
| SEC-014 | medium | A client `Connection` header can remove headers the gateway sets early | IGW-006 | closed at 99d4aef, design only |
| SEC-015 | low | ADR-0005 does not decide on `Upgrade` requests with a body | IGW-007, for IGW-006 | closed at 99d4aef, design only |
| SEC-016 | medium | AWS credential endpoints are not in the class `metadata`; one needs no exception at all | IGW-005 | closed at 6cc1f26, rest moved to SEC-022 |
| SEC-017 | low | Two forms of IPv4 inside IPv6 are accepted | IGW-005 | closed at 6cc1f26 |
| SEC-018 | medium | `True-Client-IP`, `Client-IP`, `Proxy` and similar headers from the client are forwarded | IGW-005, for IGW-013 | closed at 6cc1f26, rules only |
| SEC-019 | low | `allow` accepts protected header names written with `.` or another special character | IGW-005 | closed at 6cc1f26 |
| SEC-020 | low | A file of 1 MiB can make the parser use about 600 MB | IGW-005 | accepted by the owner on 2026-12-29, until Phase 7 or reload while serving |
| SEC-021 | medium | The split of IGW-006 leaves settings that load but are not enforced, and loses one criterion | IGW-006, IGW-014, IGW-008 | closed at 6cc1f26, design only, rest moved to SEC-023 |
| SEC-022 | low | The metadata server of GKE needs only the class `link-local` | IGW-005 | closed at afa16e9 |
| SEC-023 | low | IGW-016 lifts the start refusal for all limits and timeouts without a test for each | IGW-006, IGW-016, IGW-017 | closed at 6eb6bfb, design only |
| SEC-024 | medium | No task limits the number of connections, so idle clients can block all others once the build is exposed | IGW-016 | closed at 90b3c63, design only |
| SEC-025 | low | An upstream that is the gateway itself turns one request into an endless loop | IGW-006 | open, fixed in code at 0968b4c, one criterion missing in IGW-020 |
| SEC-026 | low | Several HTTP/2 `cookie` fields reach the HTTP/1.1 upstream as several headers | IGW-013 | closed at 90b3c63 |
| SEC-027 | low | HTTP/1.0 clients get chunked responses | IGW-009 | closed at 90b3c63, rest moved to SEC-030 |
| SEC-028 | low | Response headers meant for one connection reach the client, and no task owns response headers | IGW-013 | closed at 90b3c63, rest moved to IGW-019 |
| SEC-029 | low | A key file that everyone can read is accepted without a word, and no task covers it | IGW-006 | closed at 90b3c63 |
| SEC-030 | low | HTTP/1.0 clients still get interim responses such as `100 Continue` | IGW-006 | closed at 0968b4c |
| SEC-031 | low | After one extra byte the gateway no longer notices that the client is gone | IGW-016 | open, criterion in IGW-016 |

## IGW-006 round 3, commit 0968b4c, 2027-01-02

No critical, high or medium finding is open, and there is no new one. **PASS** for trusted test traffic only. Open and low: SEC-025 and SEC-031.

- **SEC-025:** the code is fixed. In a network namespace, a secondary address in the same subnet and one with its own `/32` are refused. Other addresses start. With `ip_nonlocal_bind` on, the secondary address still starts and would loop. `proxy.md` documents this and says that IGW-020 covers it, but the criteria of IGW-020 name only a loop through another proxy. **Needed:** a criterion there for a direct loop, with a secondary address and `ip_nonlocal_bind = 1`.
- **SEC-030:** closed. HTTP/1.0 clients get only the final response, for `GET` and `HEAD`. HTTP/1.1 clients still get 100 and 103. The test runs without `#[ignore]`.
- **SEC-031:** the behaviour is unchanged, as decided. ADR-0006 names it, and IGW-016 has a testable criterion. It stays open until that criterion is met.

**Close path:** 24 kinds of request over plaintext and TLS, with a client that stays silent and keeps its socket open. They cover 400, 404, 405 and 502 from the gateway, 400 from Pingora, and normal responses that close. Every connection was gone from the gateway after at most 2 seconds, except early responses of the upstream, which belong to IGW-015. 300 silent clients at once were all released. Each request got exactly one answer, also with a body or a hidden request sent during the discard, and nothing of it reached the upstream. The error that `request_filter` returns caused no second answer and no output, with `RUST_LOG=trace`.

**Broadcast and multicast upstreams:** not a finding. The configuration already rejects multicast and `240.0.0.0/4`. Only the broadcast address of a local subnet is refused as "the gateway itself". The refusal is right, because TCP cannot connect to such an address (tested), and only the message is inexact.

**Criteria of IGW-012, IGW-015 and IGW-016:** they match the revised ADR-0006. One detail for IGW-016: the 2 seconds of rule 1 start after the answer is written. A client that does not read an earlier large response can delay that write without a limit. The test for "a client that stops reading the response" should include an answer of the gateway itself.

**Opinion on ADR-0006, for the owner:** accept it. Both additions I asked for are in it, and its promises now match what I measured.

Not tested: IPv6.

## IGW-006 round 2, commit 90b3c63, 2027-01-02

No critical, high or medium finding is open. **PASS** for trusted test traffic only. Open and low: SEC-025, SEC-030 and SEC-031.

- **SEC-024:** closed as a design finding. IGW-016 now limits connections, checks the file limit at start and covers idle clients, half of a second head and HTTP/2 streams.
- **SEC-026:** closed, over HTTP/1.1 and HTTP/2.
- **SEC-027:** closed for the final response. A body without a length ends with the connection. The rest is SEC-030.
- **SEC-028:** closed. Naming `Content-Length` or `Transfer-Encoding` in `Connection` does not change the framing. `Server`, `Alt-Svc` and `Content-Length` in a 204 belong to IGW-019.
- **SEC-029:** closed. Mode 0602 and 0666 are refused, 0644 gives a warning, a named pipe is refused.

What held under attack:

- **Discarded bodies:** endless uploads, with a length and chunked, ended after 2 seconds with up to 4.3 GiB read and 22 MB of memory. Requests hidden in or after the body were never answered or forwarded, over plaintext and TLS. 500 such clients at once used 510 file descriptors and 40 MB, and all were released.
- **Extra bytes:** a line break, NUL, a second request and 200 KB, sent together with the request or later, always gave one 200 and one request at the upstream. This also holds after earlier requests on the connection.
- **Extra bytes at the moment the response ends:** in 3000 attempts the second request was either dropped or served as a normal next request, always complete and with its own response.
- **Output:** none, with `RUST_LOG=trace`. By reading the code, the panic hook prints only file and line.

**Opinion on ADR-0006, for the owner:** accept it, after two additions to its consequences. First, SEC-031. Second, "never served" is too strong: a byte that arrives just as the response ends can start a normal next request. That is harmless, because the request passes every check. Rule 1 is limited in time, needs no memory and forwards nothing.

### SEC-025: still open (low)

- **Where:** `is_local` in `crates/gateway-proxy/src/own_address.rs`.
- **What works:** the listener's own address, loopback and the address that the system picks as source are refused.
- **Exploit:** with a listener on `0.0.0.0`, a second address of the same interface and subnet passes, because the system picks the first one as source. The same goes for other addresses of a network assigned to `lo`. In a private network namespace with `10.5.0.5` and `10.5.0.6`, the upstream `10.5.0.6` started, and one `GET` used all 500 file descriptors.
- **Fix:** also refuse when a UDP socket can be bound to the address. With `ip_nonlocal_bind` switched on, every address can be bound, so that case needs care. Otherwise list the gap in `proxy.md`; IGW-020 stops the loop itself.
- **Test:** `sec_025_one_request_cannot_loop_through_the_gateway` covers the listener's own address. The second address needs a network namespace, so no test covers it.

### SEC-030: interim responses for HTTP/1.0 (low)

- **Where:** `early_request_filter` or `response_filter` in `crates/gateway-proxy/src/proxy.rs`.
- **Problem:** RFC 9110 section 15.2 forbids 1xx responses to an HTTP/1.0 client. A `100` or `103` from the upstream reaches it, for `GET` and `HEAD`. An old client or proxy can take it for the final response, and then the real one for the next.
- **Fix:** ignore interim responses for HTTP/1.0, for example with `set_ignore_info_resp`.
- **Test:** `sec_030_an_http10_client_gets_no_interim_response`, ignored.

### SEC-031: client that left is not noticed (low)

- **Where:** rule 2 of ADR-0006; `early_request_filter` in `crates/gateway-proxy/src/proxy.rs`.
- **Exploit:** send a request to a slow upstream, then a line break, then close. Without the line break the gateway cancels the upstream request, as `proxy.md` says. With it, 50 clients that had left still held 50 client and 50 upstream connections after 5 seconds. Nothing ends them before the upstream answers.
- **Fix:** name it in ADR-0006 and `proxy.md`. In IGW-016, count these connections until the request ends, and test that `upstream_read` and `request_total_ms` end them. It is low only while IGW-016 is done before untrusted traffic.
- **Test:** `sec_031_extra_bytes_do_not_hide_a_client_that_left`, ignored.

**Note:** a named pipe as the configuration file still makes the start wait without a message. The operator chooses that file, so this is not a finding.

Not tested: IPv6, and a panic in the running gateway, because no input caused one.

## IGW-006, commit 0b3767c, 2026-12-29

No critical or high finding. **PASS** for trusted test traffic only. SEC-024 to SEC-029 are open. SEC-024 must be closed before the build faces untrusted traffic.

Everything below ran against the real binary over sockets. The lasting tests are in `tests/security/tests/proxy.rs`. They build the gateway first. Four of them are ignored, one for each of SEC-025 to SEC-028, and fail today.

What held under attack:

- **Routing:** about 60 kinds of HTTP/1.1 request and 50 kinds of HTTP/2 request. The upstream always got the host and path that the router used, or nothing. The spelling of `Host` still goes upstream as sent (IGW-013).
- **Hidden requests:** none reached the upstream, neither behind an ambiguous or chunked body, nor behind a body the gateway left unread, nor when `Connection` named `Content-Length`.
- **HTTP/2 to HTTP/1.1:** line breaks, NUL, spaces and colons in names, values, method, path and authority were all refused.
- **Mix-up between clients:** 12,000 requests from 48 clients at once, with bodies in random pieces, clients that gave up and upstreams that closed early. Nobody got the response of another client. Surplus bytes that an upstream sends together with its response are dropped. If a faulty upstream sends them later, they can still become the answer to the next request on that connection. That is a limit of reusing HTTP/1.1 connections, so upstreams must be trusted to send correct HTTP.
- **Upgrades:** h2c and WebSocket stay off, and a 101 gives 502, also from an HTTP/1.0 response.
- **TLS:** 1.0 and 1.1, weak ciphers and renegotiation by the client are refused. A key file without an end stops at 1 MiB.
- **Output:** 60,000 broken HTTP/1.1 requests and 6000 connections with broken HTTP/2 frames gave no output and no crash, with `RUST_LOG=trace`. Start errors name neither the key nor its path.
- **Start refusals:** found no file that avoids them. Closed or full output channels do not disturb the start.
- **Dependencies:** `cargo audit` finds no vulnerability in 224 packages, and the 3 known warnings about unmaintained crates. All packages come from crates.io under permissive licences.

Not tested: IPv6 listeners, because the test machine has no IPv6. Statements about RFCs and browsers are from memory.

Covered by the restriction to trusted traffic and by a later task: identical `Content-Length` twice, `gzip, chunked` and bare LF are forwarded in clean form or as sent (IGW-012); heads up to about 1 MiB, so 100 connections held 100 MB (IGW-016); no time limit for connecting to an upstream (IGW-016); client identity headers (IGW-013).

**Notes on later tasks:** everything that `proxy.md` defers to IGW-008, IGW-009 and IGW-012 to IGW-017 has a criterion there, with two small gaps. Only IGW-008 has a criterion to remove its entry from the start warning; IGW-012, IGW-013, IGW-015 and IGW-016 need one too. `proxy.md` promises 504 with IGW-016, but the criteria ask for it only at the end of the total time, not when connecting to or reading from the upstream takes too long.

### SEC-024: no limit on connections (medium)

- **Where:** `docs/agentic/BACKLOG.md`, IGW-016; `serve` in `crates/gateway-proxy/src/lib.rs`. `SPRINT.md` allows untrusted traffic after IGW-017, and no task before that limits connections.
- **Exploit:** open connections and send nothing. With a limit of 100 file descriptors, 200 idle connections stopped the gateway from answering anyone. Common systems allow 1024. Timeouts alone do not help, because the client connects again.
- **Also:** a connection that has served one HTTP/1.1 request has no time limit for the next request head: half a head was still accepted after 66 seconds. An idle HTTP/2 connection was still open after 75 seconds. IGW-016 describes only the first head.
- **Fix:** add to IGW-016 a limit for client connections below the limit of file descriptors, with a reserve for upstream connections, and a documented limit for HTTP/2 streams (100 by default today). Test `client_keepalive_s` with an idle HTTP/2 connection and with half of a second request head.

### SEC-025: the gateway as its own upstream (low)

- **Where:** `run` in `crates/gateway-proxy/src/lib.rs`. `configuration.md` and the threat model list this as not checked.
- **Exploit:** listener `0.0.0.0:8080` and upstream `127.0.0.1:8080` with `loopback` allowed. One `GET` used all 2000 file descriptors, and other clients then got 502. It is low because it needs a mistake in the file.
- **Fix:** refuse to start when the upstream has the listener's port and either the same address or, for a listener on `0.0.0.0` or `[::]`, any address of the host. A loop over a second proxy needs a marker in the request, such as `Via`; give that to a later task.
- **Test:** `sec_025_one_request_cannot_loop_through_the_gateway`.

### SEC-026: several `cookie` fields (low)

- **Where:** `upstream_request_filter` in `crates/gateway-proxy/src/proxy.rs`.
- **Problem:** HTTP/2 clients may split cookies into several fields, and browsers do. RFC 9113 section 8.2.3 requires a proxy to join them with `; ` for HTTP/1.1. The upstream now gets several `Cookie` headers. A server that reads only the first or the last sees another session than a policy that reads all, or none.
- **Fix:** join them in `upstream_request_filter`, best in IGW-013.
- **Test:** `sec_026_cookie_fields_are_joined_for_http1`.

### SEC-027: chunked responses for HTTP/1.0 (low)

- **Where:** no code handles it; add it to IGW-009 or to the task for response headers.
- **Problem:** RFC 9112 section 6.1 forbids `Transfer-Encoding` in a response to an HTTP/1.0 request. The gateway sends it, also with `Connection: keep-alive`. An old proxy in front can take chunk sizes for content, store them, or lose track of where the response ends.
- **Fix:** answer HTTP/1.0 without chunks and close the connection, or refuse HTTP/1.0.
- **Test:** `sec_027_an_http10_client_gets_no_chunks`.

### SEC-028: response headers for one connection (low)

- **Where:** `upstream_response_filter` in `crates/gateway-proxy/src/proxy.rs`; `proxy.md` says that rules for response headers are "a later task", but none exists.
- **Problem:** `Keep-Alive`, `Upgrade`, `Proxy-Authenticate` and every header the upstream names in `Connection` reach the client. RFC 9110 section 7.6.1 requires a proxy to remove those named in `Connection`. `Server` with its version and `Alt-Svc`, which can send clients around the gateway, pass too. A 204 keeps its `Content-Length`.
- **Fix:** remove them in `upstream_response_filter`, and create the task for the rest.
- **Test:** `sec_028_response_headers_for_one_connection_are_removed`.

### SEC-029: key file readable by everyone (low)

- **Where:** `read` in `crates/gateway-proxy/src/tls.rs`; "Left out" in `proxy.md`.
- **Exploit:** with mode 0666 on the key the gateway starts and says nothing. Any local user can copy the key or replace it.
- **Fix:** warn at start when others can read or write the file, or refuse if they can write. If this is not wanted now, name a task for it. A key that is a named pipe also makes the start wait forever without a message; checking for a regular file solves that.

## IGW-005 final check, commit 6eb6bfb, 2026-12-29

**PASS.** Only SEC-020 (low) is open, and it waits for the owner's decision.

- **SEC-022:** closed. `169.254.169.252` needs `metadata`, and its test runs without `#[ignore]`.
- **SEC-023:** closed as a design finding. IGW-016 lifts the refusal only for fields with their own test, IGW-017 for `upgrade_idle_ms`, and the warning lists what is missing.
- **SEC-020:** the trigger is now in `ROADMAP.md`.
- **Five more removed headers** (`CF-Connecting-IP`, `CF-Connecting-IPv6`, `Fastly-Client-IP`, `X-Forwarded`, `Forwarded-For`): removed in every spelling tested, and rejected in `allow` with every separator.

**Notes for IGW-006:** the warning should also list early upstream responses (IGW-015), because they concern request smuggling. The table in `configuration.md` still gives IGW-016 for all timeouts, but the backlog gives IGW-017 for `upgrade_idle_ms`.

## IGW-005 round 2, commit 6cc1f26, 2026-12-29

No critical, high or medium finding is open. **PASS.** Open and low: SEC-020, SEC-022 and SEC-023. All gates pass, and the tests for SEC-016 to SEC-019 now run without `#[ignore]`.

- **SEC-016:** closed. All listed addresses are `metadata`, and their neighbours keep their own class.
- **SEC-017:** closed. Both forms are rejected with every class. Similar addresses that are not ISATAP or IPv4-translated are still accepted.
- **SEC-018:** closed for the rules. Nothing applies them yet; IGW-013 and IGW-014 test that.
- **SEC-019:** closed. 19 protected names with each of 12 separators are rejected in `allow`. `reject` and `remove` cannot be contradicted by `allow`, in any order or spelling.
- **SEC-021:** closed as a design finding. Each refusal names the task that lifts it, and IGW-013, IGW-014 and IGW-017 lift theirs together with tests that the setting works. IGW-016 does so only in part, see SEC-023.
- **Listener ranges and `request_total_ms`:** no gap found, also for multicast and broadcast written as IPv4-mapped IPv6.

### SEC-020: still open (low)

I agree with the architect: keep the 1 MiB limit for now. The operator owns the file, and a lower limit would not solve the problem. The trigger is right too: before a file comes from anyone else, or before reload, whichever is first. It is written only in `configuration.md`, so the later task can miss it. **Needed:** the trigger in `ROADMAP.md`, and written acceptance by the owner.

### SEC-022: metadata server of GKE (low)

- **Where:** `classify_v4` in `crates/gateway-config/src/validate/upstreams.rs`; metadata table in `docs/architecture/configuration.md`.
- **Exploit:** `address = "169.254.169.252:988"` loads with `link-local` allowed. Google [names](https://docs.cloud.google.com/kubernetes-engine/docs/troubleshooting/authentication) this address and port for the GKE metadata server, which gives credentials to pods. It is low because it still needs an exception.
- **Fix:** add `169.254.169.252` to `metadata` and to the table. Test: `sec_022_gke_metadata_server_is_metadata`, ignored until then.

### SEC-023: lifting the refusal for limits and timeouts (low)

- **Where:** `docs/agentic/BACKLOG.md`, IGW-006, IGW-016 and IGW-017; "Settings that are not enforced yet" in `configuration.md`.
- **Problem:** IGW-016 removes the check for all limits and timeouts at once. One general criterion covers most of them, although Pingora ignores at least one timeout for HTTP/2. A field that has no effect could then load without an error. `upgrade_idle_ms` is only enforced by IGW-017. That does no harm while upgrades are refused.
- **Also:** the start warning names limits and timeouts only. Until IGW-012 and IGW-013 are done, the built-in header rules and the framing check are missing too, and nothing tells the person who starts the gateway.
- **Fix:** IGW-016 tests every field with a value other than its default, for HTTP/1.1 and HTTP/2 where it applies, and keeps the refusal for a field without such a test. IGW-017 lifts it for `upgrade_idle_ms`. The warning says that the build is not safe for untrusted traffic and lists what is missing.

**Notes:** IGW-015 needs the client read timeout before IGW-016 enforces it, so it can only be tested at the default of 30 seconds. The Phase 0 assessment says that trusted proxies have no task yet, but IGW-018 exists.

## IGW-005, commit 876c789, 2026-12-29

No critical or high finding. **PASS**, with SEC-016 to SEC-021 open at this commit. The tests for SEC-016 to SEC-019 are in `tests/security/tests/configuration.rs`.

What held under attack:

- **Upstream addresses:** the forms of IPv4 inside IPv6 that the design lists, other number formats, zones and wrong classes, except SEC-016 and SEC-017.
- **Hosts:** 130,321 combinations of 19 pieces. Each accepted host is the text before the port in canonical form, so there is no second reading.
- **Routes:** no spelling variant of a stricter route's path, and no other method, reached a wider route or another host.
- **Headers:** 8 protected names in every mix of `-` and `_`. `allow` could not lift any of them.
- **Secrets:** a secret in each quoted value of a valid file and next to 18 kinds of mistakes never appeared in `Display` or `Debug` of the error. Names, hosts and canonical paths that pass their character check are printed on purpose, so a secret pasted into one of those fields can appear.
- **Hostile files:** files of 1 MiB aimed at quadratic checks took at most 0.7 s in a debug build.
- **Insecure settings:** none is a default, and no setting turns TLS verification off.
- **Dependencies:** `cargo audit` is clean. All new packages come from crates.io, under MIT or Apache-2.0, `unicode-ident` also under Unicode-3.0.

### SEC-016: credential endpoints outside `metadata` (medium)

- **Where:** `crates/gateway-config/src/validate/upstreams.rs`, `classify_v4` and `classify_v6`; address table in `docs/architecture/configuration.md`.
- **Exploit:** `address = "[fd00:ec2::23]:80"` is accepted without any exception. `169.254.170.2` and `169.254.170.23` need only `link-local`, although the design says that this class does not open metadata. These addresses give out AWS credentials for ECS tasks and EKS pods. A route to one of them gives the credentials to clients that can also send what the endpoint asks for. Only someone who edits the file can do this, so it is not high.
- **Fix:** put all three into `metadata`. Check the other providers too: `fd00:c1::a9fe:a9fe` (Oracle), `fd00:42::42` (Scaleway) and `192.0.0.192` (Oracle, old) are also accepted, but I know these only from memory.
- **Sources:** [ECS](https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html), [EKS](https://docs.aws.amazon.com/es_es/eks/latest/userguide/pod-id-agent-setup.md).

### SEC-017: other forms of IPv4 inside IPv6 (low)

- **Where:** `classify_v6` in the same file.
- **Exploit:** `[::ffff:0:169.254.169.254]:80` (IPv4-translated, `::ffff:0:0:0/96`) and `[fd00::5efe:127.0.0.1]:80` (ISATAP) are accepted. They reach the IPv4 address only if the host or network translates such addresses, which is rare.
- **Fix:** reject `::ffff:0:0:0/96`, and addresses whose fifth and sixth groups are `0:5efe` or `200:5efe`. Add both to the table.

### SEC-018: client address and `Proxy` headers (medium)

- **Where:** `REMOVED` in `crates/gateway-config/src/headers.rs`; rule 2 for headers in the path contract.
- **Exploit:** send `True-Client-IP: 127.0.0.1`. The gateway removes `X-Real-IP` and `X-Forwarded-For`, but forwards this one, and the `RealIP` middleware of [chi](https://pkg.go.dev/github.com/go-chi/chi/v5/middleware) reads it first. Rails also [reads](https://rubydoc.info/docs/rails/7.2.2/ActionDispatch/RemoteIp/GetIp:calculate_ip) `Client-IP`. `Proxy` becomes `HTTP_PROXY` in CGI programs ([httpoxy](https://httpoxy.org/)).
- **Fix:** add `True-Client-IP`, `Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP` and `Proxy` to the built-in list and the contract. No list can hold every identity header, for example `X-Remote-User`, so tell operators to add the ones their upstream trusts to `remove`. Test the new names in IGW-013.

### SEC-019: other separators in `allow` (low)

- **Where:** `same_name` in `headers.rs` and its use in `headers()` in `validate.rs`.
- **Exploit:** `allow = ["x.forwarded.for"]` loads, and the client's header is then forwarded. An upstream that turns every special character into `_` reads it as `X-Forwarded-For`. The operator must allow the name first. That some CGI servers do this is from memory.
- **Fix:** when checking `allow`, treat every character other than a letter or digit as `-`. Do the same for the structural names, so that `content.length` is rejected.

### SEC-020: memory while parsing (low)

- **Where:** `MAX_FILE_LEN` in `crates/gateway-config/src/lib.rs`.
- **Exploit:** a file within the 1 MiB limit reached a peak of about 600 MB, in debug and release builds. In a container with less memory the process is killed instead of reporting an error. The file belongs to the operator today, so the effect is small.
- **Fix:** refuse such files before parsing, or use a lower size limit. Settle this before anyone else can supply or change the file (Phase 7), and before reload while running.

### SEC-021: gaps after the split of IGW-006 (medium)

I compared every criterion of the old IGW-006 with the new tasks. All moved except these:

- **Settings without effect:** until IGW-014 to IGW-017 are done, `tls`, `ca_file`, `http2`, limits, timeouts and `upgrade` load, but no criterion says what the proxy does with them. It could send plaintext to an upstream configured with `tls`. **Fix:** IGW-006 refuses to start when the file asks for something it does not enforce yet, at least upstream `tls` and `http2`, and `upgrade`.
- **Lost:** `/%61dmin?x=%2e` was to reach the upstream over HTTP/1.1 and HTTP/2. IGW-006 now covers HTTP/2 clients only. **Fix:** add the HTTP/2 upstream to IGW-014, together with the header rules of IGW-013.
- **Exposure rule:** `SPRINT.md` allows untrusted traffic after IGW-017. IGW-008 (no secrets in logs, including Pingora's own messages) and IGW-009 (conformance suite) are not part of that rule. **Fix:** add both.
- **Old references:** the path contract, ADR-0005 and the Phase 0 assessment still name IGW-006 for work that moved.

The rule for path rewrites is not lost. It moved to `ROADMAP.md`, because the format has no rewrites.

**Note for IGW-014:** `server_name` may contain `_`. Pingora then also accepts a certificate in which `_` in the first label is replaced by `-`. Either test this or reject `_` in `server_name`.

## Fifth review, commit 19fcac8, 2026-12-29

No critical, high or new finding. Open: SEC-012 (low), which only needs the owner's decision. All gates pass.

The fourth review closed SEC-013 too early. Its probe used only HTTP/1.1 upstreams, so it missed responses from an HTTP/2 upstream that end on the header or on trailers. Code review found this.

- **SEC-013:** closed again, for the new mechanism with one `HttpModule`. A new probe, written from the ADR, ran 22 kinds of early response from HTTP/1.1 and HTTP/2 upstreams, including `HEAD`, each with a `Content-Length` and a chunked request. No late byte reached the upstream and every connection closed. With the module's error switched off, late bytes reached the upstream in all of them.
- **Upgraded connection:** the module did not disturb a WebSocket tunnel. Data went both ways, also after 200,000 bytes.
- **Bare CR:** a raw CR in the path, query, version, method separator or a header gave 400 and never reached the upstream, also with an empty line before the request. `%0D%0A` passes, `%0D` alone does not. Lowercase `%0d` passes, which is correct, because Pingora writes a raw CR in uppercase.
- **IGW-010:** the first property holds in the model for all short paths over a small alphabet, see `igw_010_near_match_survives_every_variant`. The second property matches "deny beats allow".
- **"Not covered", whitespace after conversion:** correct. glibc turns `/admin%20%E2%80%8B` into `/admin ` and `/admin%E2%80%8B` into `/admin`, so it adds no new risk to what the owner accepted in SEC-010.

**Note for IGW-006, availability only:** the client read timeout also applies inside a WebSocket tunnel. With 0.7 s, a tunnel closed when the client was silent for longer, although nothing was wrong. Set a separate, longer timeout after a 101. Slow answers to complete requests were not affected.

## Fourth review, commit 99d4aef, 2026-12-29

No critical or high finding. Open: SEC-012 (low), which only needs the owner's decision.

`cargo test --workspace` still **fails**: one test in `crates/gateway-core/tests/path_contract.rs` expects 103 characters in rule 27 instead of 104. The file belongs to qa.

SEC-013 to SEC-015 are closed as design findings. The product code does not exist yet, so IGW-006 must prove each rule again. The design was checked with a throwaway Pingora 0.9.1 proxy that follows the ADR and a recording upstream. The same cases against a proxy without the rules failed, so the probe can detect the problem.

- **SEC-013:** closed. For 9 kinds of early response and for `HEAD`, with `Content-Length` and chunked bodies, the client got the whole response, no late byte reached the upstream, and the connection closed. It closed after about 0.5 s when the client sent nothing more. This includes 304 and marking only while the body is open, which the ADR lists as not tested. Requests with a complete `Content-Length` body kept their connection.
- **SEC-014:** closed. A header set in `upstream_request_filter` survived `Connection: X-Consumer-ID`, and a value sent by the client was replaced. `Connection: X-Forwarded-For` gave 400. Checked with an HTTP/1.1 upstream only.
- **SEC-015:** closed. I agree that only routes with upgrades reject an upgrade request with a body. On other routes Pingora removes `Upgrade`, so the body is an ordinary body and no tunnel can start: the upstream saw no `Upgrade` header, and an unrequested 101 gave 502. This depends on `H1UpgradePolicy::Deny` being set for every such route, because Pingora's default is not `Deny`. IGW-006 tests it.
- **SEC-012:** the two gaps in the contract text are fixed. I still agree with keeping the risk at low severity.
- **U+00BF:** correct. The third review said no character was missing from rule 27. That was wrong: the check treated every single `?` as a failed conversion, and glibc converts U+00BF to `?` on purpose. With a different marker for failed conversions in the `C` locale, all 7 characters that glibc converts to text with `?` are in rule 27.

**Note for IGW-006:** set the mark no later than the write of the last response byte. If the end of a `Content-Length` response is reported separately after its last byte, there is a short gap in which the old behaviour remains. Test it with an upstream that sends the last byte alone.

## Third review, IGW-011 and ADR-0005, commit f903efe, 2026-12-29

No critical or high finding. SEC-013 to SEC-015 concern a design; no proxy code exists yet.

`cargo test --workspace` **fails** at this commit: 5 tests in `crates/gateway-core/tests/path_contract.rs` do not know rule 28 or the longer list of rule 27. The file belongs to qa. IGW-011 cannot be done until it is updated.

### Closed

- **SEC-008:** the near match now removes one trailing `/`, covers every exact and prefix match, and defines exceptions. IGW-005 and IGW-010 test this. The model in `tests/security` passes.
- **SEC-009:** `Script-Name`, `Path-Info`, `Remote-User` and all names with unusual characters are removed, and IGW-006 tests them.
- **SEC-011:** the parser rejects exactly the 103 characters of rule 27, and rule 28 rejects segments that could shrink to dots. Checked against glibc 2.39 for every non-ASCII character in 341 locales and against NFKC: no other character gives a structural character or only dots.

### SEC-012: `?` from failed conversions (low)

- **Where:** "Not covered" in `docs/architecture/path-normalisation.md`.
- **Problem:** an upstream that converts a path to ASCII and then parses it again can read a shorter path than policy did. Other converters that replace unknown characters with `?` do the same, not only glibc.
- **Assessment:** I agree with keeping it. It needs both a lossy conversion and a second parse, and only rejecting all non-ASCII paths would prevent it. Operators with such an upstream should use allow rules. An optional ASCII-only setting per route would be a good later addition.
- **Contract gap:** guarantee 5 covers glibc conversion to ASCII only. Some other target character sets turn a currency sign into `\`. The owner accepted that under SEC-010, but "Not covered" no longer says it.
- **Needed to close:** written acceptance by the owner, and that sentence in the contract.

### SEC-013: closing after the response is not enough (medium)

- **Where:** `docs/architecture/adr/0005-ambiguous-framing.md`, connection rules; IGW-006 and IGW-009.
- **Problem:** if the upstream answers before the request body is complete, Pingora keeps reading the client connection and forwards what arrives as body. The connection does not close when the response is sent, as the ADR says. The response does carry `Connection: close`, so a proxy in front that obeys it is safe. That is the only protection in this case.
- **Fix:** when the response is complete, stop reading the request body and close the connection. A flag set at the end of the response and checked in `request_body_filter` did this in a probe. Test it with an upstream that answers early, and test that `Connection: close` is in every response to a request with `Transfer-Encoding`.

### SEC-014: `Connection` can remove gateway headers (medium)

- **Where:** `docs/agentic/BACKLOG.md`, IGW-006; "Headers that replace the path or method" in the path contract.
- **Problem:** Pingora removes every header that the client names in `Connection`. In a probe this removed a header the gateway had set in `request_filter`. A header set in `upstream_request_filter` stayed. A client could remove its own identity or forwarding header, and an upstream that treats a missing header as internal traffic would trust the request.
- **Fix:** set identity and forwarding headers only in `upstream_request_filter`, and add an IGW-006 test in which the client names each of them in `Connection`.

### SEC-015: `Upgrade` with a body (low)

- **Where:** ADR-0005, "Left out".
- **Problem:** after a 101 response the connection is a tunnel, and nothing in it is checked by policy. The rule to close after `Transfer-Encoding` does not apply to it. Pingora forwards only `websocket` upgrades.
- **Fix:** answer 400 to an upgrade request that has `Transfer-Encoding` or a `Content-Length` other than 0, and allow upgrades only on routes that enable them.

## Second review, commit a2599df, 2026-12-28

No critical or high finding. SEC-008 and SEC-009 are gaps in the contract and backlog; no product code uses them yet. They must be fixed before IGW-005, IGW-006 or IGW-010 is built from the current text.

`cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` **fail** at this commit. The cause is `crates/gateway-core/tests/path_contract.rs`, which still tests the contract before rules 25 to 27 and has an `allow` without a reason. This is not a security finding, but IGW-002 and IGW-004 cannot be done until it is updated.

Tests: `cargo test --release --manifest-path tests/security/Cargo.toml`. `cargo test --workspace` does not run this crate.

### Closed

- **SEC-001:** `%3F`, `%23` and whitespace at segment edges are rejected. Tested against the second implementation and over real sockets, HTTP/1.1 and HTTP/2.
- **SEC-002:** every duty named in the finding is now a criterion in IGW-005, IGW-006 or IGW-010.
- **SEC-003:** the headers named in the finding are in the contract and in IGW-006.
- **SEC-004:** `Debug` shows only the length.
- **SEC-005:** the added lints and `forbid` work. Integer overflow and division still pass clippy, but overflow now panics in release instead of wrapping. `split_at_mut`, `copy_from_slice` and an `allow` with a reason also pass, so parsers still need fuzzing and reviewers must read each `allow`. Lint inheritance is a criterion of IGW-003.
- **SEC-006:** the 52 NFKC characters were recomputed with Unicode 15.1 and match exactly, also for NFKD. All Unicode characters were tested in three positions.
- **SEC-007:** the table of targets changed by Pingora was reproduced over sockets. The claim about `Authorization` in Pingora errors was not reproduced; IGW-008 has a test for it.

### SEC-008: near match misses paths that end in a slash (medium)

- **Where:** `docs/architecture/path-normalisation.md`, "Near match" and the paragraph after it; `docs/agentic/BACKLOG.md`, IGW-005 and IGW-010.
- **Exploit:** The text says a deny condition uses the near match, and the character after `P` must be the end, `/` or `.`.
  - Deny on prefix `/`: for `/orders` the next character is `o`, so the deny does not apply.
  - Deny or protected exact route on `/admin/`: `/admin` does not start with `/admin/`, so it is not a near match. An upstream that ignores a trailing slash serves the same page.
  - The IGW-010 property only adds a `/`, never removes one, so it misses the second case.
  - The text does not say what happens to a condition such as "deny everything except `/public`". Using the near match for the exception would let `/Public` avoid the deny.
- **Fix:** Remove one trailing `/` from `P` before comparing, and say that a deny applies on an exact, prefix or near match. For exceptions, use the exact or prefix match. Add prefix `/`, exact `/admin/` and removing a slash to IGW-005 and IGW-010.
- **Test:** `sec_008_near_match_handles_paths_that_end_in_a_slash`, on a model of the contract text because no product code exists.

### SEC-009: `SCRIPT_NAME` changes the path at gunicorn (medium)

- **Where:** `docs/architecture/path-normalisation.md`, "Headers that replace the path or method"; `docs/agentic/BACKLOG.md`, IGW-006.
- **Exploit:** Send `GET /public/admin` with `SCRIPT_NAME: /public`. Policy sees a path below `/public`; the application gets `/admin`. Reproduced with gunicorn 27.0.1 and default settings, with the client on loopback. It needs the gateway's address in `forwarded_allow_ips`, which is loopback by default and is normally set to the proxy's address. The hyphen form and `PATH_INFO` had no effect.
- **Fix:** Remove `Script-Name`, `Path-Info` and `Remote-User` at ingress, with `_` equal to `-`. gunicorn documents all three as headers a proxy must not pass on from clients. Better, remove every header with `_` in its name unless configuration allows it. Add `SCRIPT_NAME` to the IGW-006 criterion.

### SEC-010: kept risks (low)

- **Where:** "Not covered" in the contract.
- **Whitespace inside a segment, `/admin%20x`:** I agree with keeping it. The gateway sends `%20` upstream, never a raw space. An attack needs an upstream that decodes the path, writes it unescaped into a new request line, and a second server that accepts that line. Rejecting it would break ordinary file names. Low, because two faulty servers are needed and the impact is limited to policy rules on that path.
- **Unicode conversions beyond rule 27:** full-width letters, and legacy character sets that turn characters such as the yen sign into `\`. This needs an upstream that converts after its own checks. Low.
- **Needed to close:** written acceptance by the owner. Operators with such upstreams should use allow rules instead of deny rules.

## First review, commit e1fd621, 2026-12-28

No critical or high finding. There is no router, policy engine or proxy yet, so none of these can be exploited today. The medium ones become bypasses if IGW-005 or IGW-006 is built without them.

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
