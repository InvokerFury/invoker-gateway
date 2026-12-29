# Phase 0 assessment

Date: 2026-12-28. Status: approved by the owner on 2026-12-29. Everything marked "tested" was run in `spikes/pingora-protocol`; everything else names its source or is marked as an assumption.

## 1. Repository inventory

New repository. It holds the specification, the agentic process and this assessment. There is no gateway code, schema, dashboard, package or deployment, so there is nothing to preserve or migrate.

## 2. Feature matrix

Every product feature in `MASTER_PROMPT.md` sections 3 to 16 is **missing**. Nothing is partial, broken or unverified.

## 3. Current and target architecture

Current: none. The target is the control-plane and data-plane split in section 2.1 of the spec. The parts that Phase 1 and 2 build:

```mermaid
flowchart LR
  C[Client] --> L[Listener and TLS]
  subgraph DP[Data plane process]
    L --> F[Framing and limits]
    F --> N[Normalise path, strip untrusted headers]
    N --> R[Router]
    R --> A[Authentication]
    A --> P[Policy engine]
    P --> Q[Rate limit]
    Q --> U[Upstream pool]
    S[(Immutable snapshot)] -.-> R
    S -.-> P
  end
  U --> O[API upstream]
  CP[Control plane] -->|signed, versioned config| S
  CP --- DB[(PostgreSQL)]
```

The route is matched before authentication because the route decides which authentication profile applies. An unmatched route is rejected.

## 4. Technology assessment

Versions are the latest stable on crates.io on 2026-12-28.

| Option for the data plane | For | Against |
|---|---|---|
| **Pingora 0.9.1** | HTTP/1.1, HTTP/2, WebSocket, gRPC, pooling, graceful reload, load balancing; built for this job | Pre-1.0 with breaking releases; rustls backend is marked "highly experimental"; no HTTP/3; permissive defaults, see below |
| hyper 1.13.1 and hyper-util | Stable 1.x API, very widely used, full control | We would write and secure pooling, retries, reload and HTTP/2 proxying ourselves |
| rama 0.5.0 | Broad protocol scope | Small user base (about 122,000 downloads in 90 days against 1.3 million for pingora-proxy) |

Recommendation: Pingora, with a gateway-owned hardening layer in front of routing. See ADR-0001.

Other baseline crates: axum 0.8.9, tokio 1.55.1, sqlx 0.9.1, opentelemetry 0.33.1, jsonwebtoken 12.0.0. Each gets its own review when a task first needs it.

### Protocol matrix, Pingora 0.9.1 with OpenSSL

| Capability | Result |
|---|---|
| HTTP/1.1 proxy, unbuffered streaming response | Works, tested |
| HTTP/2 downstream (TLS ALPN and h2c) to HTTP/2 upstream, bidirectional with trailers | Works, tested. A real gRPC client was not used |
| WebSocket upgrade and echo | Works, tested |
| Upstream certificate verification | On by default, self-signed upstream gave 502, tested |
| Clean stop on SIGTERM | Exits cleanly when idle, tested. Draining of active connections not tested |
| Graceful binary upgrade | Documented by Pingora, not tested |
| HTTP/3 | Not offered. The project's own gateway example says "we don't support h3" |

### Security behaviour of the defaults (all tested)

| Input | What Pingora did | What the gateway must do |
|---|---|---|
| `/a/../admin`, `/a/%2e%2e/admin`, `//admin%2Fx` | Forwarded unchanged | Normalise or reject before routing and policy |
| Client-sent `X-Forwarded-For`, `X-Consumer-ID` | Forwarded unchanged | Strip at ingress, then set its own |
| `Content-Length` with `Transfer-Encoding` | Accepted. `Content-Length` is removed from the parsed headers before the first filter runs. Corrected on 2026-12-29: the original head is still available through `Session::to_h1_raw()` | Reject, see ADR-0005 |
| No `Host` on HTTP/1.1 | Accepted and proxied | Reject with 400 |
| Bare LF line endings | Accepted, sent upstream as CRLF | Reject, see ADR-0005 |
| 100 KiB header | Accepted. The built-in limit is a constant of about 1 MiB | Enforce our own lower limit |
| Request shorter than 24 bytes on a listener with h2c on | No answer for at least 8 s | Keep h2c off by default |
| Differing duplicate `Content-Length`, duplicate `Host`, invalid `Content-Length`, `chunked, identity`, space before colon, folded header | Rejected with 400. Corrected on 2026-12-29: identical duplicates of `Content-Length` are accepted | Keep as regression tests, and reject identical duplicates too (ADR-0005) |

## 5. Dependency review

`cargo audit` on the spike (215 crates): no vulnerabilities, 3 unmaintained warnings, all without a fix: `chrono`, `derivative`, `unsafe-libyaml`. The gateway should not use them directly.

RustSec lists request-smuggling advisories for Pingora fixed in 0.8.0 (RUSTSEC-2026-0033 and RUSTSEC-2026-0034), a cache-poisoning one (RUSTSEC-2026-0035), an HTTP/2 denial of service (RUSTSEC-2025-0070) and an earlier smuggling issue (RUSTSEC-2025-0037). Two of them bypassed proxy-level access control, which is the product's main job. We need prompt upgrades, and our own framing tests rather than trust in the library.

WAF: Coraza is written in Go. The Rust crate `coraza` 0.1.0 is a community project (`ferronweb/coraza-rs`), about 1,200 downloads in 90 days, and places a Go runtime inside the gateway process. See ADR-0003.

## 6. Threat model summary

| Threat | Main control | Where |
|---|---|---|
| Path confusion bypasses policy | One canonical path for router, policy and upstream | IGW-004 |
| Request smuggling | Reject ambiguous framing, raw-socket tests | IGW-007, IGW-009 |
| Forged identity or client IP | Strip at ingress, explicit trusted-proxy CIDRs | IGW-013; CIDRs have no task yet |
| Cross-tenant access | Tenant in every key and lookup | Phase 3 and 4 |
| SSRF through upstream settings | Address checks at configuration time and at connect time | Phase 2 |
| Forged or old configuration | Signed, versioned snapshots, no downgrade | Phase 8 |
| Secret leakage | Redacting types, no secrets in exports | From Phase 1 |
| Resource exhaustion | Limits on headers, bodies, time, concurrency | IGW-016, Phase 5 |

The gateway cannot prevent object-level authorization flaws (BOLA) inside upstream applications by itself.

## 7. Performance risks

No measurements exist, so there is no throughput target. Risks to watch: allocation during path normalisation, large policy sets, the cost of telemetry labels, and body copies if a WAF is enabled. Baselines come in Phase 2, on the same hardware as an NGINX comparison.

## 8. Data model, UI and operations gaps

All missing. The data model waits until Phase 4 has fixed the policy semantics; Phase 1 and 2 use a validated file. The dashboard waits for a stable management API (Phase 7). Packages must link the OpenSSL of each target distribution, so RPM and DEB builds are needed per distribution version.

## 9. Risk register

| Risk | Likelihood | Impact | Response |
|---|---|---|---|
| Breaking change or advisory in Pingora | High | High | Exact version pin, wrap it in `gateway-proxy`, conformance suite on each upgrade |
| Ambiguous framing accepted by Pingora | Certain | High | ADR-0005 before any exposure to untrusted traffic |
| Agents approve each other's work | Medium | High | Independent criteria, no shared summaries, owner review |
| Hook guard bypassed by a script | Medium | Medium | Owner reviews each merge, sandboxing. Branch protection on `main` is available but not yet switched on, so nothing on the server blocks a push |
| Scope: 12 phases for a small team | High | Medium | One slice at a time, no agent added before its trigger |

## 10. Plan and first slice

Phase order follows the spec. The proposed first slice is **IGW-002 and IGW-004**: a small workspace and the path normaliser as a pure library with property tests. It needs no network code, can be tested alone, and closes the most direct policy bypass found above.
