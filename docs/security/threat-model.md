# Threat model: request paths

Covers only path handling (IGW-004). Other areas are added when their code exists.

**Asset:** access rules that depend on the path. **Attacker:** any client that can send a request; it controls every byte of the target and the headers. **Goal:** make policy decide on one path while the upstream serves another.

| Threat | Control | State |
|---|---|---|
| Dot segments, `//`, `;`, `\`, encoded slash, double encoding, NUL, invalid UTF-8 | `CanonicalPath::parse` rejects them | Verified against a second implementation and models of upstream decoders |
| Two encodings of one path | One canonical form | Verified |
| Resource use | Paths over 8192 bytes are rejected first, one linear pass, at most one buffer of input size | Verified by reading the code |
| Encoded `?`, `#`, space | None | SEC-001 |
| Case, trailing slash, suffix, prefix boundary | Router and policy, not built | SEC-002 |
| Path replaced by a header | Ingress, not built | SEC-003 |
| Unicode look-alikes | None | SEC-006 |
| Code that reads the path from somewhere else, such as `uri.path()` | Only `CanonicalPath` may reach router, policy and upstream | Check in IGW-006 |

**Trust boundary:** the gateway trusts nothing before `parse`. The query is not checked by `parse` and must not be used for decisions without its own contract.
