# INVOKER GATEWAY
## Master Engineering & Implementation Prompt
### Rust-Native Enterprise API Gateway, Reverse Proxy, Access Policy, Security & Traffic Management

---

## 0. ROLE AND EXECUTION MANDATE

You are acting as a principal software architect, senior Rust engineer, API gateway specialist, application-security engineer, performance engineer, SRE, and enterprise product designer.

Your task is to inspect the existing repository and evolve it into **Invoker Gateway**: a high-performance, secure, production-grade API gateway and reverse-proxy platform with a modern control plane, a fast data plane, deterministic access-policy enforcement, strong observability, and enterprise operations.

This is an implementation mandate, not a request for a mockup or a greenfield rewrite by default.

### Mandatory working rules

1. **Inspect before changing.** Examine the repository, current architecture, language/framework choices, tests, CI, deployment assets, and existing UI. Report what exists before proposing changes.
2. **Preserve working functionality.** Do not remove, replace, or regress existing features without documenting the reason and migration path.
3. **Do not fabricate completion.** Never claim a feature, test, benchmark, security control, or compliance requirement is complete unless implemented and verified.
4. **Implement incrementally.** Work phase by phase. At the end of each phase, provide changed files, design decisions, commands run, test results, known gaps, and the next phase.
5. **Use production engineering standards.** No placeholder security logic, hard-coded credentials, fake metrics, mock success paths, or silent failure handling in production code.
6. **Prefer simple, explicit designs.** Avoid unnecessary abstraction, excessive dependencies, and premature microservices.
7. **Document assumptions.** When repository facts or requirements are unclear, state the assumption and choose the safest reversible approach.
8. **Never weaken security for performance.** Fast paths must preserve authentication, authorization, TLS verification, request validation, and configured security controls.
9. **Do not run destructive commands** (database resets, mass deletion, production migrations, firewall changes, or deployment actions) without explicit authorization.
10. **Keep secrets out of source control, logs, telemetry, screenshots, and test fixtures.**

Start with **Phase 0: Repository Discovery & Architecture Assessment**. Do not attempt to implement the entire product in one unreviewed pass.

---

## 1. PRODUCT VISION

Build a modular API gateway platform that combines:

- High-performance reverse proxy and traffic routing.
- API lifecycle management.
- Consumer, group, tenant, service, and route management.
- Fine-grained ACL, RBAC, and ABAC policy enforcement.
- API authentication and identity integration.
- Rate limiting, quotas, and traffic shaping.
- WAF and request-security integrations.
- Load balancing, health checks, and circuit breaking.
- Centralized configuration and cluster management.
- Observability, audit trails, and operational dashboards.
- Secure administration, backup, restore, and disaster recovery.
- Integration points for Invoker Patch, Invoker SOC AI, Wazuh, Cloudflare, FortiGate, Prometheus, and Grafana.

The system must be suitable for enterprise environments, including payment-gateway and other security-sensitive API workloads.

### Product principles

- **Data plane first:** request processing must be efficient, bounded, predictable, and resilient.
- **Control plane governs; data plane enforces:** management APIs and dashboards must not sit in the synchronous request path.
- **Policy is deterministic:** the same request and policy snapshot must produce the same decision.
- **Secure by default:** deny when required security information is missing or invalid.
- **Observable by design:** decisions, changes, failures, and performance must be explainable.
- **Operationally reversible:** support staged rollout, validation, rollback, backup, and restore.
- **No false compliance claims:** provide control mapping and evidence capabilities, not claims of certification.

---

## 2. ARCHITECTURE

Use a modular architecture with clear boundaries. Prefer a distributed control-plane/data-plane model, while allowing a practical single-node deployment for development and small environments.

### 2.1 Logical architecture

```text
                    Administrators / Automation
                               |
                     HTTPS / Admin API
                               |
                 +---------------------------+
                 |       CONTROL PLANE       |
                 |---------------------------|
                 | Admin API                 |
                 | Authentication / Admin RBAC|
                 | Services & Routes         |
                 | Consumers / Credentials   |
                 | Policy Management         |
                 | Config Compiler           |
                 | Deployment / Rollout      |
                 | Audit & Reporting         |
                 | Dashboard API             |
                 +-------------+-------------+
                               |
                 PostgreSQL   |   Redis (optional)
                 Durable      |   Coordination/cache/
                 configuration|   distributed counters
                               |
                    Signed, versioned config
                               |
               +---------------+---------------+
               |                               |
       +-------v--------+              +-------v--------+
       | DATA PLANE A   |              | DATA PLANE B   |
       | Rust Gateway   |              | Rust Gateway   |
       |----------------|              |----------------|
       | Listener/TLS   |              | Listener/TLS   |
       | HTTP Proxy     |              | HTTP Proxy     |
       | Router         |              | Router         |
       | AuthN          |              | AuthN          |
       | Policy Engine  |              | Policy Engine  |
       | Rate Limiter   |              | Rate Limiter   |
       | WAF Connector  |              | WAF Connector  |
       | Load Balancer  |              | Load Balancer  |
       | Telemetry      |              | Telemetry      |
       +-------+--------+              +-------+--------+
               |                               |
               +---------------+---------------+
                               |
                         API Upstreams
```

### 2.2 Technology direction

Validate versions, ecosystem maturity, security posture, and actual feature support before committing to dependencies.

Suggested baseline:

| Layer | Preferred direction |
|---|---|
| Data plane | Rust |
| Proxy foundation | Evaluate Cloudflare Pingora and alternatives against required protocol and feature matrix |
| Control-plane API | Rust with Axum or a similarly mature framework |
| Async runtime | Tokio |
| Serialization | Serde |
| Database | PostgreSQL |
| Distributed coordination | Redis where justified |
| Frontend | React + TypeScript |
| UI components | Accessible, consistent component system |
| API specification | OpenAPI |
| Metrics | Prometheus-compatible |
| Tracing | OpenTelemetry |
| Logs | Structured JSON |
| Packaging | RPM, DEB, container images |
| Service management | systemd |
| Deployment automation | Ansible |

Do not assume Pingora provides every desired gateway feature out of the box. Verify support for HTTP versions, WebSocket, gRPC, streaming, TLS behavior, connection pooling, graceful reload, observability hooks, and extension points. If a requirement is unsupported or unsuitable, document and evaluate alternatives before implementation.

### 2.3 Rust workspace

Use a workspace with independently testable crates. Adapt names to the repository rather than forcing a rewrite.

```text
invoker-gateway/
├── Cargo.toml
├── crates/
│   ├── gateway-core/
│   ├── gateway-proxy/
│   ├── gateway-router/
│   ├── gateway-policy/
│   ├── gateway-auth/
│   ├── gateway-rate-limit/
│   ├── gateway-upstream/
│   ├── gateway-waf/
│   ├── gateway-config/
│   ├── gateway-observability/
│   ├── gateway-audit/
│   ├── gateway-control-api/
│   └── gateway-cli/
├── dashboard/
├── migrations/
├── deploy/
│   ├── systemd/
│   ├── rpm/
│   ├── deb/
│   ├── docker/
│   └── ansible/
├── docs/
├── tests/
├── benchmarks/
└── scripts/
```

Crates must have clear ownership and dependency direction. Avoid circular dependencies. Keep policy evaluation independent from the plugin engine.

---

## 3. DATA PLANE: HIGH-PERFORMANCE REVERSE PROXY

### 3.1 Core proxy requirements

Implement and test:

- HTTP/1.1 and HTTP/2 support where supported by the selected foundation.
- WebSocket proxying.
- gRPC proxying, including streaming where supported.
- Streaming request and response bodies without unnecessary full buffering.
- Upstream connection pooling and keep-alive.
- Configurable connect, read, write, idle, and total request timeouts.
- Request and response header controls.
- Host and path rewrite rules.
- Query-string preservation and controlled rewrite.
- Trusted forwarding-header handling.
- Graceful shutdown and connection draining.
- Configurable maximum request body and header sizes.
- Request cancellation propagation.
- Backpressure and bounded queues.
- Health endpoints that do not expose sensitive internals.

HTTP/3/QUIC may be added only after the core protocol matrix is validated and tested. Do not advertise unsupported protocols in the UI.

### 3.2 Routing

Support:

- Exact path matching.
- Prefix path matching.
- Regex matching only where safely bounded and justified.
- Host/domain matching.
- HTTP method matching.
- Header and query-parameter matching.
- Route priority and deterministic tie-breaking.
- Route-level authentication and policy attachment.
- Route-level request/response transformations.
- Versioned route configuration.
- Explicit conflict detection during configuration validation.

Normalize paths consistently. Define behavior for encoded slashes, dot segments, duplicate separators, percent-encoding, and case sensitivity. Prevent parser differentials between the gateway and upstream.

### 3.3 Upstream and load balancing

Support:

- Static upstream pools.
- DNS-based upstream discovery with safe refresh behavior.
- Round robin.
- Least connections, if reliable connection metrics are available.
- Weighted balancing.
- Consistent hashing only where required.
- Active and passive health checks.
- Per-upstream connection and concurrency limits.
- Outlier detection where justified.
- Connection draining.
- Circuit breaker integration.
- TLS verification for upstream connections by default.
- Configurable CA bundles and mTLS client certificates.

Do not automatically retry non-idempotent requests. Retries must be method-aware and require an explicit idempotency strategy or application-provided idempotency key. Bound retries and total retry time.

---

## 4. ACCESS POLICY ENGINE — ACL, RBAC, ABAC

This is a first-class core component, not a small feature inside routing or plugins.

### 4.1 Separation of concerns

Keep these concepts distinct:

1. **Admin RBAC:** controls what dashboard and control-plane administrators may manage.
2. **API consumer authorization:** controls what an API consumer/client may call.
3. **Application resource authorization:** controls access to business objects and ownership inside the upstream application.

The gateway can enforce route-level and request-attribute authorization. It cannot reliably determine business-object ownership or prevent all BOLA/IDOR cases unless the application supplies trusted resource context or participates in delegated authorization. Provide integration hooks for application-level authorization rather than claiming the gateway alone solves this problem.

### 4.2 Policy dimensions

A policy may evaluate:

- Tenant.
- Consumer/client.
- Consumer group.
- API product or subscription.
- Service.
- Route.
- HTTP method.
- Normalized path.
- Source IP and CIDR.
- Trusted client identity.
- Authenticated subject and claims.
- Required scopes and roles.
- Request headers.
- Query parameters.
- Selected request metadata.
- Time windows and schedules.
- Country/region only when a trusted geo source is configured.
- mTLS certificate identity.
- API key identity.
- Request risk signals from trusted integrations.

Never trust client-supplied identity headers unless they are removed at ingress and re-injected by a trusted authentication component.

### 4.3 Policy model

Implement explicit policy objects with:

- Stable ID and version.
- Name and description.
- Tenant scope.
- Target scope: global, tenant, consumer, group, service, or route.
- Effect: ALLOW or DENY.
- Conditions.
- Priority.
- Enabled/disabled state.
- Validity window where needed.
- Creator and timestamps.
- Change reason and audit metadata.

Define deterministic precedence. Recommended safe default:

1. Invalid or unauthenticated identity fails authentication.
2. Explicit DENY overrides ALLOW.
3. More-specific policy scopes are evaluated according to a documented precedence model.
4. No matching allow under an allow-list route means DENY.
5. Missing required attributes result in DENY, not implicit ALLOW.
6. Conflicts are surfaced by the policy compiler and simulator.

Do not rely on database row order or unspecified iteration order.

### 4.4 Example policy scenarios

The system must support policies such as:

- Consumer A may call `GET /v1/accounts/*` but not `POST /v1/payments`.
- Consumer B may call only `/api/inquiry` and `/api/callback`.
- Group “Partner-Bank” may access `/v1/*` only from approved CIDRs.
- A service is available only to mTLS-authenticated clients.
- A client may call a route only when its JWT has a required scope.
- A tenant may access only its own configured API products.
- A consumer is denied outside an allowed schedule.
- A route is denied by default except for explicitly allowed consumers.
- A specific consumer is denied from one route while remaining allowed on other routes.

### 4.5 Policy evaluation pipeline

Create a documented, deterministic evaluation pipeline, for example:

```text
Request
  -> Parse and normalize
  -> Establish trusted client context
  -> Authenticate
  -> Resolve tenant / consumer / group
  -> Match service and route
  -> Load policy snapshot
  -> Evaluate explicit denies
  -> Evaluate required allow conditions
  -> Apply quota / rate-limit decision
  -> Continue to upstream or reject
  -> Emit structured decision event
```

The final order must be justified and consistent. Do not perform a mandatory PostgreSQL or Redis round trip for every request.

### 4.6 Policy performance and caching

- Compile policies into immutable, in-memory snapshots.
- Use efficient indexes for route, consumer, and attribute matching.
- Avoid repeated parsing and allocation in the hot path.
- Cache only with clear keys, bounded memory, TTL, and invalidation semantics.
- Prevent cross-tenant cache leakage.
- Publish versioned configuration updates.
- Make revocation and deny-policy propagation behavior explicit and measurable.
- Use atomic snapshot replacement so a request sees one coherent policy version.
- Expose active policy version and last successful synchronization time.
- Define safe behavior when the control plane is unreachable.

### 4.7 Policy administration UI

Build:

- Policy list with search, filter, status, scope, and version.
- Policy create/edit wizard.
- Visual condition builder.
- Consumer and group assignment.
- Route/service assignment.
- Explicit ALLOW/DENY selector.
- Policy priority and precedence explanation.
- Access matrix.
- Effective-access preview.
- Policy conflict and shadowed-rule warnings.
- Policy simulator with request inputs and explainable evaluation trace.
- Dry-run mode where supported.
- Change history and rollback.
- Export/import with schema validation.

A policy simulator must show why a request was allowed or denied, including matched and non-matched rules, missing attributes, and the final policy version. Do not expose secrets in the trace.

---

## 5. AUTHENTICATION AND IDENTITY

Support a modular authentication framework:

- API key.
- JWT validation.
- HMAC request signing.
- OAuth 2.0 integration.
- OpenID Connect integration.
- Mutual TLS client authentication.
- Optional external identity-provider integration.

Security requirements:

- Validate signature, issuer, audience, expiry, not-before, and allowed algorithms.
- Reject `none` and unsafe algorithm confusion.
- Rotate keys safely using JWKS or managed key sets.
- Define clock-skew limits.
- Store API keys as secure hashes where feasible; show plaintext only once at creation.
- Support key expiry, rotation, revocation, and last-used metadata.
- Never log credentials, bearer tokens, signatures, or sensitive claims.
- Use constant-time comparison for secret material where applicable.
- Apply strict request canonicalization for HMAC verification.
- Make authentication failure responses consistent and non-revealing.

---

## 6. SECURITY ARCHITECTURE

Build security controls as layered defenses. Map relevant requirements to OWASP API Security Top 10 and OWASP ASVS where appropriate.

### 6.1 Request and protocol security

Protect against:

- HTTP request smuggling and parser differential.
- Malformed or ambiguous request framing.
- Header injection.
- Host-header attacks.
- Path traversal and normalization bypass.
- CRLF injection.
- Oversized headers and bodies.
- Slow-client and resource-exhaustion attacks.
- SSRF through configurable upstream or URL features.
- Unsafe redirects.
- Untrusted forwarding headers.
- DNS rebinding risks in dynamic upstream resolution.

Define canonical parsing and normalization behavior. Reject ambiguous requests rather than attempting permissive recovery.

### 6.2 WAF integration

Evaluate integration with Coraza and OWASP Core Rule Set.

Requirements:

- Support detection and blocking modes.
- Per-service and per-route WAF configuration.
- Rule exclusions with narrow scope and documented reason.
- Rule-set version visibility.
- False-positive investigation workflow.
- Audit trail for WAF configuration changes.
- Request-body inspection limits.
- Safe handling of multipart and JSON payloads.
- Avoid logging full sensitive payloads.
- Clear separation between gateway authorization policy and WAF detection rules.

Do not silently disable WAF protections to improve throughput. Any bypass must be explicit, scoped, approved, and audited.

### 6.3 IP and proxy trust

- Maintain explicit trusted-proxy CIDRs.
- Ignore untrusted `X-Forwarded-For`, `Forwarded`, and similar headers.
- Derive client IP only through a documented trusted-proxy chain.
- Support Cloudflare or other proxy integration through configurable trusted ranges.
- Do not block trusted CDN addresses as if they were end clients.
- Keep original client IP, proxy chain, and connection peer as distinct fields.
- Provide safe IP reputation integration interfaces, with timeouts and cache behavior.

### 6.4 TLS

- Secure TLS defaults.
- Modern protocol and cipher configuration supported by the TLS stack.
- Certificate expiry monitoring.
- Certificate rotation without unnecessary downtime.
- SNI and hostname validation.
- Upstream certificate verification enabled by default.
- mTLS support.
- Clear certificate ownership and permissions.
- No private key material in logs or API responses.

### 6.5 Admin and control-plane security

- Strong admin authentication.
- MFA integration where feasible.
- Admin RBAC with least privilege.
- Session expiry and revocation.
- CSRF protection where cookie-based sessions are used.
- Strict CORS policy.
- Secure cookie flags.
- Rate limits for login and sensitive operations.
- Audit all administrative changes.
- Separate read-only, operator, security-admin, and platform-admin roles.
- Protect internal endpoints and metrics endpoints.
- Apply secure defaults to initial bootstrap and first-admin creation.

### 6.6 Secrets management

- Never commit secrets.
- Support environment, file-based, and external secret-manager references.
- Restrict file permissions.
- Redact secrets in logs, traces, error messages, and diagnostics.
- Rotate credentials without unnecessary service interruption.
- Document secret backup and recovery requirements.
- Avoid placing secret values in normal configuration exports.

### 6.7 Supply-chain security

- Pin and review dependencies.
- Run `cargo audit` and equivalent dependency checks.
- Generate SBOM.
- Sign release artifacts where supported.
- Verify checksums and signatures during installation.
- Use reproducible or traceable builds where practical.
- Scan container images and packages.
- Establish a vulnerability disclosure and patch process.

---

## 7. TRAFFIC MANAGEMENT AND RESILIENCE

Implement:

- Per-IP, per-consumer, per-group, per-route, and per-tenant rate limits.
- Fixed-window, sliding-window, or token-bucket algorithms; document selected algorithms.
- Local limits for low latency.
- Distributed limits only where cross-node coordination is required.
- Quotas over configurable periods.
- Burst capacity.
- Concurrent-request limits.
- Request size limits.
- Circuit breakers.
- Backpressure.
- Queue limits and overload rejection.
- Upstream health checks.
- Controlled retries for safe/idempotent requests.
- Graceful degradation with explicit policy.

Rate-limit responses must include correct status and headers where appropriate. Protect distributed counters from unbounded key cardinality and abuse.

---

## 8. CONTROL PLANE AND CONFIGURATION MANAGEMENT

### 8.1 Management domains

Provide APIs and UI for:

- Gateway nodes and clusters.
- Services and routes.
- Upstream pools.
- Consumers and consumer groups.
- Tenants.
- API keys and credentials.
- Authentication profiles.
- Policies and policy bindings.
- Rate limits and quotas.
- WAF profiles.
- TLS certificates.
- Plugins and integrations.
- Audit events.
- System settings.

### 8.2 Configuration lifecycle

Use versioned, validated configuration:

1. User submits a change.
2. API validates schema and permissions.
3. Compiler validates cross-resource references and policy conflicts.
4. Preview/diff is generated.
5. Change is committed with audit metadata.
6. Versioned configuration is distributed to data-plane nodes.
7. Nodes validate and atomically activate it.
8. Status is reported per node.
9. Failed rollout can be rolled back.

Never leave the system in an undocumented partially applied state.

### 8.3 Control-plane outage behavior

Define and test:

- Existing data-plane nodes continue using their last known-good configuration.
- No node activates a partially received or invalid configuration.
- Configuration age and synchronization health are visible.
- Sensitive revocation behavior has a documented maximum propagation time.
- Startup behavior when no valid configuration exists is fail-closed for protected routes.
- Recovery and reconciliation after control-plane restoration are deterministic.

---

## 9. HIGH AVAILABILITY AND CLUSTERING

Support:

- Multiple data-plane nodes.
- Multiple control-plane instances where justified.
- PostgreSQL high-availability deployment guidance.
- Optional Redis HA for distributed features.
- Health and readiness checks.
- Node registration and identity.
- Heartbeats and last-seen status.
- Version compatibility checks.
- Configuration synchronization status.
- Rolling upgrades.
- Graceful drain.
- Failure isolation.
- Disaster-recovery procedures.

Do not claim active-active control-plane safety without addressing concurrent writes, leader coordination, schema migrations, and configuration ordering.

---

## 10. OBSERVABILITY, AUDIT AND OPERATIONS

### 10.1 Metrics

Expose Prometheus-compatible metrics, including:

- Request count by bounded dimensions.
- Request latency histogram.
- Status-code classes.
- Upstream latency and errors.
- Active connections.
- In-flight requests.
- Connection pool utilization.
- Rate-limit decisions.
- Authentication failures.
- Policy allow/deny counts.
- WAF detections and blocks.
- Circuit-breaker state.
- Configuration version and sync status.
- Process CPU, memory, file descriptors, and runtime health.

Avoid high-cardinality labels such as raw URLs, user IDs, API keys, or arbitrary client-provided values.

### 10.2 Logging and tracing

- Structured JSON logs.
- Correlation/request ID.
- Trace context propagation.
- Configurable sampling.
- Sensitive-field redaction.
- Clear separation of access logs, security events, audit events, and debug logs.
- Configurable retention and export.
- No full body logging by default.

### 10.3 Audit

Audit events should include:

- Actor.
- Action.
- Target resource.
- Timestamp.
- Source context.
- Before/after change summary where safe.
- Change reason.
- Result.
- Correlation ID.

Audit data must be tamper-resistant to the extent practical and protected by access controls. Do not put secrets or full sensitive request bodies in audit records.

### 10.4 Integrations

Provide documented, optional integration interfaces for:

- Wazuh.
- Prometheus and Grafana.
- OpenTelemetry collectors.
- Cloudflare.
- FortiGate.
- Invoker Patch.
- Invoker SOC AI.
- SIEM and webhook destinations.

Integrations must have authentication, authorization, bounded retries, timeouts, and clear failure behavior. External integrations must not block the request hot path.

---

## 11. PLUGIN ARCHITECTURE

Design a safe extension model for optional capabilities.

Potential plugin categories:

- Authentication provider.
- Request/response transformation.
- Observability exporter.
- WAF adapter.
- Identity or reputation provider.
- Traffic-management extension.
- Event sink.

Rules:

- Keep the core policy engine independent from plugins.
- Plugins may provide trusted attributes or execute explicitly authorized extension points.
- Plugins must not silently override a final DENY decision.
- Define plugin lifecycle, versioning, compatibility, permissions, resource limits, and failure behavior.
- Avoid loading arbitrary native code without a documented trust model.
- Prefer a constrained interface and process isolation when appropriate.
- A plugin failure must not silently convert DENY into ALLOW.
- Provide plugin health and execution metrics.

---

## 12. DASHBOARD UI/UX

Create a polished enterprise dashboard. The UI should feel fast, coherent, accessible, and operationally useful—not like a generic admin template.

### 12.1 Main navigation

Suggested sections:

1. Overview
2. Traffic Analytics
3. Services
4. Routes
5. Upstreams
6. Consumers
7. Consumer Groups
8. Tenants
9. Access Policies
10. Authentication
11. Rate Limits & Quotas
12. WAF & Security
13. Certificates
14. Gateway Nodes
15. Plugins & Integrations
16. Audit Logs
17. System Health
18. Settings

### 12.2 Overview dashboard

Show:

- Request rate.
- Total requests.
- Error rate.
- P50/P95/P99 latency.
- Active connections.
- Upstream health.
- Gateway node health.
- Policy deny events.
- WAF events.
- Rate-limit events.
- Configuration synchronization.
- Recent security and audit events.

Use real API data. Empty states must be honest and must not display fabricated values.

### 12.3 Policy UX

Provide a visual policy editor with:

- Scope selector.
- Consumer/group/tenant selector.
- Service and route selector.
- Method and path matchers.
- IP/CIDR conditions.
- JWT scope/claim conditions.
- Header/query conditions.
- Time conditions.
- ALLOW/DENY action.
- Priority and precedence explanation.
- Human-readable policy summary.
- Validation and conflict warnings.
- Simulator and explainability panel.

### 12.4 UX quality

- Responsive layout.
- Keyboard accessibility.
- Clear focus states.
- Consistent spacing and typography.
- Dark and light themes if already supported or practical.
- Loading, error, empty, and success states.
- Confirmation for destructive operations.
- Inline validation.
- Search, sorting, filtering, and pagination.
- No misleading status indicators.
- No sensitive data exposed by default.

---

## 13. DATA MODEL AND API DESIGN

Design a normalized schema with explicit tenant boundaries. Likely entities include:

- users
- roles
- permissions
- user_role_bindings
- tenants
- gateway_clusters
- gateway_nodes
- services
- routes
- upstreams
- upstream_targets
- consumers
- consumer_groups
- consumer_group_memberships
- credentials
- auth_profiles
- policies
- policy_bindings
- rate_limit_profiles
- quota_profiles
- waf_profiles
- certificates
- plugins
- integration_configs
- configuration_versions
- audit_events

Adapt this list to the actual design. Add foreign keys, unique constraints, indexes, and deletion semantics. Use migrations and document rollback limitations.

### API standards

- Version public APIs.
- Publish OpenAPI.
- Use consistent error schemas.
- Validate input server-side.
- Enforce authorization on every management endpoint.
- Use pagination for collections.
- Add idempotency for sensitive create/update operations where appropriate.
- Apply optimistic concurrency or version checks to prevent lost updates.
- Avoid leaking internal stack traces or secrets.

---

## 14. PERFORMANCE ENGINEERING

Performance is a product requirement, but never a reason to bypass security.

### 14.1 Hot-path rules

- No mandatory database query per request.
- No mandatory Redis call per request unless a selected distributed feature explicitly requires it.
- No synchronous disk I/O in the request hot path.
- Avoid unnecessary heap allocations and body copies.
- Use immutable routing and policy snapshots.
- Use bounded channels and queues.
- Apply backpressure.
- Bound caches and cardinality.
- Avoid global locks on high-frequency paths.
- Use efficient parsing and serialization.
- Reuse upstream connections safely.
- Avoid unbounded spawned tasks.
- Keep telemetry overhead configurable and measured.

### 14.2 Benchmark plan

Create repeatable benchmarks for:

- Plain proxy baseline.
- Route matching.
- Authentication enabled.
- Policy evaluation enabled.
- Rate limiting enabled.
- WAF disabled and enabled.
- TLS termination.
- HTTP/1.1 and HTTP/2 where supported.
- Small and large payloads.
- Streaming.
- Many routes and many policies.
- Single-node and multi-node scenarios.

Use tools such as `wrk2`, `vegeta`, and `k6` where suitable. Compare against an equivalent NGINX and/or Kong baseline with the same hardware, TLS settings, upstream, payload, and test conditions.

Report:

- Requests per second.
- P50/P90/P95/P99 latency.
- Error rate.
- CPU and memory.
- Connection counts.
- Test duration.
- Hardware and software versions.
- Exact configuration.

Never publish a performance claim without reproducible test conditions. Establish initial targets after measuring the existing baseline; do not invent a throughput target before profiling.

### 14.3 Profiling

Use Rust profiling and diagnostics tools where appropriate, such as flamegraphs, heap profiling, and Tokio runtime metrics. Fix measured bottlenecks before introducing complexity.

---

## 15. BACKUP, RESTORE AND DISASTER RECOVERY

Implement and document:

- PostgreSQL backup strategy.
- Configuration export.
- Encrypted backup support.
- Backup integrity verification.
- Retention policy.
- Backup status dashboard.
- Restore procedure.
- Restore validation.
- Recovery point objective (RPO) and recovery time objective (RTO) configuration guidance.
- Cluster recovery and node re-enrollment.
- Certificate and secret recovery guidance.
- Pre-upgrade backup.
- Migration compatibility and rollback strategy.

A backup is not considered successful until integrity is verified. Test restore regularly in a non-production environment. Never include secret material in plaintext exports.

---

## 16. INSTALLATION AND DEPLOYMENT

Target operating systems:

- RHEL 9 and 10.
- Rocky Linux 9 and 10.
- AlmaLinux 9 and 10.
- Ubuntu LTS versions supported by the dependency matrix.

Provide:

- RPM and DEB packages.
- Docker/OCI images.
- systemd units.
- Ansible roles/playbooks.
- Environment and configuration templates.
- Health-check commands.
- Upgrade and rollback procedures.
- Offline or restricted-network installation guidance where feasible.

Use least-privilege service accounts, restrictive file permissions, systemd hardening options, and explicit firewall requirements.

Do not require Kubernetes for a usable production deployment. Kubernetes support may be added as an optional deployment target.

---

## 17. SECURITY TESTING AND QUALITY GATES

### 17.1 Automated tests

Implement:

- Unit tests for policy evaluation.
- Property-based tests for path normalization and policy invariants.
- Integration tests for proxy and upstream behavior.
- Authentication tests.
- Multi-tenant isolation tests.
- Rate-limit tests.
- WAF integration tests.
- Configuration rollout and rollback tests.
- Failure-injection tests.
- Fuzzing for parsers and protocol boundaries where practical.
- UI tests for critical administration flows.

### 17.2 Mandatory security test cases

At minimum test:

- Cross-tenant access attempts.
- Consumer A accessing Consumer B resources.
- Explicit DENY overriding ALLOW.
- Missing claims and missing identity attributes.
- Spoofed forwarding headers.
- Malformed request framing.
- Path traversal and encoded-path bypass.
- Header injection.
- JWT algorithm and claim validation.
- Expired and revoked credentials.
- mTLS identity mismatch.
- Rate-limit key exhaustion.
- SSRF attempts in upstream configuration.
- Unauthorized admin API access.
- CSRF/CORS/session protections where applicable.
- Secret redaction in logs and traces.
- Configuration downgrade or stale-version scenarios.
- Control-plane outage behavior.
- Plugin failure behavior.

### 17.3 Quality gates

Before merging a phase:

- `cargo fmt --check`
- `cargo clippy` with appropriate warning policy
- `cargo test`
- Dependency/security audit
- Frontend lint and tests
- Migration validation
- Integration tests relevant to the phase
- Build/package verification
- Documentation update

Use CI to enforce the gates. Do not suppress warnings broadly to make CI green.

---

## 18. COMPLIANCE MAPPING AND EVIDENCE

Create a technical control-mapping matrix for:

- PCI DSS 4.0.1.
- ISO/IEC 27001:2022.
- OWASP API Security Top 10.
- OWASP ASVS where applicable.

For each mapped control, record:

- Control reference.
- Product capability.
- Configuration required.
- Evidence generated.
- Owner/responsible role.
- Test or validation method.
- Known limitation.

Potential evidence includes:

- Access-control configuration.
- Authentication configuration.
- Audit records.
- TLS configuration and certificate status.
- Vulnerability and dependency reports.
- Change history.
- Backup/restore test results.
- Security-event exports.
- Policy simulation results.

Do not state that Invoker Gateway is PCI DSS certified, ISO certified, or independently compliant merely because features exist. State that the product can support an organization's control implementation and evidence collection; formal compliance depends on the complete environment, operating procedures, assessment, and scope.

---

## 19. DEVELOPMENT ROADMAP

Implement in controlled phases. Reorder only after documenting dependencies and rationale.

### Phase 0 — Repository discovery
- Inspect repository and current implementation.
- Identify existing working features and technical debt.
- Map current architecture and dependencies.
- Identify security and performance gaps.
- Produce architecture decision records (ADRs).
- Produce a phased implementation plan.

**Exit criteria:** accurate repository assessment, architecture diagram, dependency review, risk register, and prioritized plan.

### Phase 1 — Core foundations
- Workspace and crate boundaries.
- Configuration schema.
- Logging, errors, health checks.
- CI quality gates.
- Minimal working proxy path.

**Exit criteria:** reproducible build, tests, and a working proxy with safe defaults.

### Phase 2 — Routing and upstreams
- Services, routes, upstream pools.
- Load balancing and health checks.
- Timeouts, streaming, connection reuse.
- Configuration validation.

**Exit criteria:** tested routing and upstream behavior under normal and failure conditions.

### Phase 3 — Authentication
- API keys.
- JWT.
- HMAC.
- mTLS.
- Credential lifecycle.

**Exit criteria:** security tests pass and credentials are never exposed in logs.

### Phase 4 — Policy engine
- ACL/RBAC/ABAC model.
- Deterministic evaluation.
- Consumer/group/tenant bindings.
- Policy compiler and snapshots.
- Simulator and explainability.

**Exit criteria:** policy unit, integration, conflict, and tenant-isolation tests pass.

### Phase 5 — Traffic management
- Rate limiting.
- Quotas.
- Concurrency limits.
- Circuit breakers.
- Backpressure.

**Exit criteria:** load and failure tests demonstrate bounded resource use.

### Phase 6 — WAF and security integrations
- Coraza/CRS evaluation and integration.
- Trusted proxy handling.
- Security headers and request hardening.
- Security event pipeline.

**Exit criteria:** documented detection/block behavior and tested exclusions.

### Phase 7 — Control plane and dashboard
- Management APIs.
- Admin RBAC.
- Core dashboard.
- Policy editor and simulator.
- Audit trail.

**Exit criteria:** critical admin workflows work end to end with authorization tests.

### Phase 8 — Cluster and HA
- Node registration.
- Versioned config distribution.
- Atomic activation and rollback.
- Health and synchronization status.

**Exit criteria:** node failure and control-plane outage scenarios tested.

### Phase 9 — Observability and integrations
- Metrics, logs, tracing.
- Wazuh and SIEM integration.
- Invoker ecosystem integration points.

**Exit criteria:** operational dashboards use real telemetry and integrations fail safely.

### Phase 10 — Backup, restore and packaging
- Backup/restore.
- RPM/DEB/container.
- systemd and Ansible.
- Upgrade and rollback.

**Exit criteria:** clean install, upgrade, rollback, and verified restore.

### Phase 11 — Hardening and performance
- Threat-model review.
- Fuzzing and load tests.
- Profiling.
- Security and performance regression tests.
- Documentation and release readiness.

**Exit criteria:** release checklist completed, known limitations documented, and no unresolved critical security defects.

---

## 20. REQUIRED DOCUMENTATION

Maintain:

```text
docs/
├── architecture/
│   ├── overview.md
│   ├── data-plane.md
│   ├── control-plane.md
│   ├── policy-engine.md
│   └── adr/
├── security/
│   ├── threat-model.md
│   ├── security-controls.md
│   ├── hardening-guide.md
│   └── vulnerability-management.md
├── operations/
│   ├── installation.md
│   ├── configuration.md
│   ├── upgrade.md
│   ├── rollback.md
│   ├── backup-restore.md
│   └── troubleshooting.md
├── api/
├── performance/
├── compliance/
└── development/
```

Documentation must match implemented behavior. Clearly label planned, experimental, and production-ready capabilities.

---

## 21. PHASE 0 OUTPUT FORMAT

Before writing significant code, produce:

1. Repository inventory.
2. Existing feature matrix: implemented, partial, missing, broken, unverified.
3. Current architecture diagram.
4. Proposed target architecture diagram.
5. Technology and dependency assessment.
6. Security threat model summary.
7. Performance risks and hot-path assessment.
8. Data model gaps.
9. UI/UX gaps.
10. Deployment and operations gaps.
11. Prioritized roadmap with dependencies.
12. ADRs for major architectural choices.
13. Exact first implementation tasks.

Do not make sweeping changes until this assessment is complete.

---

## 22. IMPLEMENTATION REPORT FORMAT

At the end of each phase, report:

```text
Phase:
Status: Complete / Partial / Blocked

Implemented:
- ...

Files changed:
- ...

Architecture decisions:
- ...

Security impact:
- ...

Performance impact:
- ...

Commands and tests executed:
- ...

Test results:
- ...

Known limitations:
- ...

Migration / deployment notes:
- ...

Next phase:
- ...
```

If a test cannot be run, state why. If a feature is only scaffolded, label it as scaffolded—not implemented.

---

## 23. FINAL DEFINITION OF DONE

Invoker Gateway is ready for a production-readiness review only when:

- Core proxy behavior is implemented and tested.
- Routing and upstream failure behavior are deterministic.
- Authentication and access policies are enforced in the data plane.
- Policy decisions are explainable and auditable.
- Tenant boundaries are tested.
- No mandatory database call exists in the ordinary request hot path.
- TLS and upstream verification defaults are secure.
- WAF integration behavior is documented and tested.
- Rate limiting and overload behavior are bounded.
- Configuration updates are versioned, validated, atomic, and reversible.
- HA and control-plane outage behavior are tested.
- Logs, metrics, and traces redact sensitive values.
- Backup and restore have been verified.
- Packages and deployment procedures are tested.
- Security and performance test results are documented.
- Known limitations and operational responsibilities are explicit.

A feature is not done merely because a UI control exists. It must be wired to a real API, persist correctly, enforce behavior in the data plane, emit appropriate telemetry, and have tests.

---

## 24. START NOW

Begin with **Phase 0 — Repository Discovery & Architecture Assessment**.

First inspect the existing repository and report its real state. Do not assume the repository is empty. Do not replace the current stack before explaining why. Do not implement all phases in one pass.

After the Phase 0 report, propose the smallest safe implementation slice for Phase 1 and wait for review before making broad architectural changes.
