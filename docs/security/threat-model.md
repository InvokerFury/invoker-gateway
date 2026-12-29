# Threat model: request paths and framing

Covers path handling (IGW-004, IGW-011) and the framing design (ADR-0005). Other areas are added when their code exists.

**Asset:** access rules that depend on the path. **Attacker:** any client that can send a request; it controls every byte of the target and the headers. **Goal:** make policy decide on one path while the upstream serves another.

| Threat | Control | State |
|---|---|---|
| Dot segments, `//`, `;`, `\`, encoded slash, double encoding, NUL, invalid UTF-8 | `CanonicalPath::parse` rejects them | Verified against a second implementation and models of upstream decoders |
| Two encodings of one path | One canonical form | Verified |
| Resource use | Paths over 8192 bytes are rejected first, one linear pass, at most one buffer of input size | Verified by reading the code |
| Encoded `?`, `#`, whitespace at a segment edge | Rejected by rules 25 and 26 | Verified |
| Whitespace inside a segment | None, kept on purpose | SEC-010, accepted by the owner |
| Case, trailing slash, suffix, prefix boundary | Near match in router and policy, not built | Definition checked with a model, tests in IGW-005 and IGW-010 |
| Path or method replaced by a header | Removed or rejected at ingress, not built | Tests in IGW-006 |
| Characters that converters turn into structural characters, or delete | Rejected by rules 27 and 28 | Verified for glibc 2.39 to ASCII and NFKC |
| Characters that converters replace with `?` | None | SEC-012, accepted by the owner |
| Other Unicode and legacy character set conversions | None | SEC-010, accepted by the owner |
| Code that reads the path from somewhere else, such as `uri.path()` | Only `CanonicalPath` may reach router, policy and upstream | Check in IGW-006 |

**Trust boundary:** the gateway trusts nothing before `parse`. The query is not checked by `parse` and must not be used for decisions without its own contract.

## Request framing

**Goal of the attacker:** make the gateway and a proxy in front of it disagree on where a request ends. Nothing below is built yet.

| Threat | Control | State |
|---|---|---|
| Conflicting or malformed length headers, bare LF or CR in the head | Check on the raw head, 400 and close | Probed, sufficient for the head |
| Disagreement on where a chunked body ends | Close the connection after such a request, and stop reading the body when the response is complete | Probed with HTTP/1.1 and HTTP/2 upstreams, tests in IGW-006 and IGW-009 |
| Client removes gateway headers through `Connection` | Set them in `upstream_request_filter` | Probed, test in IGW-006 |
| Unchecked traffic in an upgraded connection | Upgrades are off unless the route enables them; no upgrade request with a body | Probed, tests in IGW-006 |
