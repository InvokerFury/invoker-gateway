# ADR-0005: Reject ambiguous framing from the retained raw request head

Status: Proposed. Date: 2026-12-29. Task: IGW-007.

**Context.** The spec wants ambiguous requests rejected, not repaired. When `Transfer-Encoding` (TE) is present, Pingora 0.9.1 removes `Content-Length` (CL) from the parsed headers before any filter runs. It also accepts bare LF in the request head. The Phase 0 assessment concluded that filters cannot see the conflict. That is wrong: Pingora keeps the original head bytes, and `Session::to_h1_raw()` returns them in every filter.

**Decision.** `gateway-proxy` checks the raw head as the first step of `early_request_filter`, before routing, policy or upstream contact.

For HTTP/1.x it answers 400 and closes the connection when the head has any of these:

- LF without CR before it, or CR without LF after it
- both CL and TE, or either of them more than once
- a CL value that is not only digits, which includes lists such as `3, 3`
- a TE value other than `chunked`, ignoring case. `gzip, chunked` is rejected too

HTTP/1.0 with TE is already rejected by Pingora and stays a regression test.

For HTTP/2 there is no raw head. More than one CL field gives 400. The `h2` crate already resets the stream for TE, for differing CL values and for a body that does not match CL.

Three connection rules go with it:

- After any HTTP/1.1 request with TE, the client connection closes once the response is sent. The head check cannot see chunk lines in the body, so we do not rely on Pingora and a proxy in front of us agreeing on where a chunked body ends.
- HTTP/1.1 pipelining stays off, which is Pingora's default.
- No other gateway code turns keep-alive back on for a request.

**Options compared.** Each was run with raw sockets against a recording upstream, unless a source reference is given.

| Option | Result |
|---|---|
| Pingora option or git main | No option to reject. Main behaves the same in every probe case. The accessor used here exists in both |
| Patched fork | Works with a change of a few lines for CL with TE. Bare LF would need more. We would carry a copy of `pingora-core` through every upgrade |
| Check before Pingora parses | Ruled out. `ConnectionFilter` sees only the address (`listeners/connection_filter.rs`). A stream wrapper in `ServerApp::process_new` (`apps/mod.rs`) works after TLS, but must find where each body ends to find the next head, so it is a second HTTP parser that can disagree with the first |
| **Check on the retained head** | Recommended. Rejects over plain TCP and TLS, on reused and pipelined connections, and when the head arrives in two parts |
| Accept the rewrite | Not chosen, see below |

**Why not accept the rewrite.** The upstream is safe: it receives only TE, with chunks written again by Pingora. A proxy in front that uses CL is also safe by default, because Pingora closes the connection after such a request and the hidden second request was never served. That safety is one keep-alive flag. When a filter set keep-alive again, the hidden request was served. It also repairs the request, which the spec forbids, and leaves bare LF open.

**Consequences.**

- About 30 lines of our own code on the request path: one pass over the head, no allocation needed. Performance is not measured.
- Clients that send bare LF, repeated identical CL or `gzip, chunked` get 400. RFC 9112 lets a server accept the first two, so some old clients may break.
- HTTP/1.1 clients that upload with chunked encoding reconnect after each request. HTTP/2 and requests with CL are not affected.
- An empty line before the request line stays accepted, as RFC 9112 section 2.2 advises.
- We depend on `to_h1_raw()` returning the original bytes. IGW-009 checks this on every Pingora upgrade. If it stops, use the fork.
- ADR-0001 does not need to be reopened.

**Left out.** Our own HTTP parser, a fork, a configuration switch to relax the check, and checks on responses from the upstream. `Upgrade` requests with a body were not tested.

**Sources.** `pingora-core` 0.9.1: `src/protocols/http/v1/server.rs` (lines 399 to 430 and 1307), `src/protocols/http/server.rs` (line 562). [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112) sections 2.2, 6.1 and 6.3.
