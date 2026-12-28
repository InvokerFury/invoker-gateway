# ADR-0004: Start with three crates

Status: Accepted by the owner on 2026-12-29. Date: 2026-12-28.

**Context.** The spec suggests 13 crates and also asks to avoid needless abstraction.

**Decision.** Start with `gateway-core` (types, path normalisation, errors), `gateway-config` (schema, validation, snapshot) and `gateway-proxy` (Pingora integration and binary). Add each other crate from the spec when its first feature is built. `gateway-policy` depends only on `gateway-core`.

**Consequences.** No empty crates that look like features. The names in the spec are reserved.
