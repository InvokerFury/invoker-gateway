# ADR-0001: Pingora as the data-plane foundation

Status: Accepted by the owner on 2026-12-29. Date: 2026-12-28.

**Context.** The spec asks for Rust, HTTP/1.1, HTTP/2, WebSocket, gRPC, pooling and graceful reload, and asks us to verify Pingora before choosing it.

**Decision.** Build `gateway-proxy` on Pingora, pinned to an exact version starting at 0.9.1. No other crate may expose Pingora types. The gateway owns normalisation, header stripping and limits instead of relying on Pingora defaults.

**Why.** The required protocols worked in the spike. Using hyper directly would make us write and secure pooling, reload and HTTP/2 proxying ourselves.

**Consequences.** We track a pre-1.0 library with past smuggling advisories, so each upgrade runs the conformance suite (IGW-009). HTTP/3 stays out of scope and out of the UI. If IGW-007 finds no acceptable way to reject ambiguous framing, this ADR is reopened.
