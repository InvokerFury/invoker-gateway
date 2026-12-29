# Threat model: request paths, framing and configuration

Covers path handling (IGW-004, IGW-011), the framing design (ADR-0005) and the configuration file (IGW-005). Other areas are added when their code exists.

**Asset:** access rules that depend on the path. **Attacker:** any client that can send a request; it controls every byte of the target and the headers. **Goal:** make policy decide on one path while the upstream serves another.

| Threat | Control | State |
|---|---|---|
| Dot segments, `//`, `;`, `\`, encoded slash, double encoding, NUL, invalid UTF-8 | `CanonicalPath::parse` rejects them | Verified against a second implementation and models of upstream decoders |
| Two encodings of one path | One canonical form | Verified |
| Resource use | Paths over 8192 bytes are rejected first, one linear pass, at most one buffer of input size | Verified by reading the code |
| Encoded `?`, `#`, whitespace at a segment edge | Rejected by rules 25 and 26 | Verified |
| Whitespace inside a segment | None, kept on purpose | SEC-010, accepted by the owner |
| Case, trailing slash, suffix, prefix boundary | Near match in router and policy | Router verified, policy not built, tests in IGW-010 |
| Path, method or identity replaced by a header | Rules in the snapshot; applied at ingress, not built | Rules verified, tests in IGW-013 and IGW-014. The list cannot be complete, operators add their own names |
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
| Disagreement on where a chunked body ends | Close the connection after such a request, and stop reading the body when the response is complete | Probed with HTTP/1.1 and HTTP/2 upstreams, tests in IGW-012, IGW-015 and IGW-009 |
| Client removes gateway headers through `Connection` | Set them in `upstream_request_filter` | Probed, tests in IGW-013 and IGW-014 |
| Unchecked traffic in an upgraded connection | Upgrades are off unless the route enables them; no upgrade request with a body | Probed, tests in IGW-017 |

## Configuration file

**Assets:** the upstream network, the secrets the file refers to, and the access rules. **Trust:** the operator who writes the file is trusted, but makes mistakes. In Phase 7 other people will edit upstreams and routes, and then they are attackers here too.

| Threat | Control | State |
|---|---|---|
| Upstream address reaches loopback, link-local or metadata | IP literals only, classes that need an exception | Verified. The list of metadata addresses cannot be complete |
| DNS answer changes after the check | No host names in the format | Verified; a check at connect time comes with DNS |
| Author of an upstream also writes its exception | None, accepted while the operator owns the file | Must change before Phase 7 |
| Upstream is the gateway itself | None, the design lists it as not checked | Open gap, availability only |
| Request host and configured host are read differently | One parser for both, exact match, no default host | Verified for the parser, the `Host` sent upstream is tested in IGW-013 |
| Request falls through to a weaker route | Near match gives 404, a wrong method gives 405 | Verified |
| Secret in an error or in `Debug` | Values are not printed, secrets are references | Verified. Names, hosts and paths are printed after a character check |
| Hostile file | 1 MiB limit, own thread with a large stack | Time verified. Memory: SEC-020, must be solved before Phase 7 or reload |
| Insecure setting nobody notices | `plaintext = true` is explicit, no switch for TLS verification | Verified for the file |
| Setting that the proxy does not enforce yet | It refuses to start, not built | Tests in IGW-006, and in each task that lifts a refusal |
| Request that never ends | `request_total_ms`, not built | Tests in IGW-016 |
