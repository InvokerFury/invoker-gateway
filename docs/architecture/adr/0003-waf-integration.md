# ADR-0003: WAF runs outside the gateway process

Status: Accepted by the owner on 2026-12-29. Date: 2026-12-28.

**Context.** Coraza is a Go library. The available Rust binding is a young community crate that embeds a Go runtime.

**Decision.** Plan Coraza as a separate local process behind a `gateway-waf` interface with timeouts, body limits and an explicit per-route choice of what happens when it is unavailable. The default is to block. Build it in Phase 6.

**Why.** A crash or memory growth in the WAF then cannot take the proxy down, and the Rust process has no second runtime.

**Consequences.** Extra latency per inspected request, to be measured in Phase 6 before this is accepted.
