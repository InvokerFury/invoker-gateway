# Threat model: request paths

Covers only path handling (IGW-004). Other areas are added when their code exists.

**Asset:** access rules that depend on the path. **Attacker:** any client that can send a request; it controls every byte of the target and the headers. **Goal:** make policy decide on one path while the upstream serves another.

| Threat | Control | State |
|---|---|---|
| Dot segments, `//`, `;`, `\`, encoded slash, double encoding, NUL, invalid UTF-8 | `CanonicalPath::parse` rejects them | Verified against a second implementation and models of upstream decoders |
| Two encodings of one path | One canonical form | Verified |
| Resource use | Paths over 8192 bytes are rejected first, one linear pass, at most one buffer of input size | Verified by reading the code |
| Encoded `?`, `#`, whitespace at a segment edge | Rejected by rules 25 and 26 | Verified |
| Whitespace inside a segment | None, kept on purpose | SEC-010, owner decides |
| Case, trailing slash, suffix, prefix boundary | Near match in router and policy, not built | SEC-008: the definition misses paths that end in `/` |
| Path or method replaced by a header | Removed or rejected at ingress, not built | SEC-009: `SCRIPT_NAME` is missing |
| Unicode look-alikes of structural characters | Rejected by rule 27 | Verified |
| Other Unicode and legacy character set conversions | None | SEC-010, owner decides |
| Code that reads the path from somewhere else, such as `uri.path()` | Only `CanonicalPath` may reach router, policy and upstream | Check in IGW-006 |

**Trust boundary:** the gateway trusts nothing before `parse`. The query is not checked by `parse` and must not be used for decisions without its own contract.
