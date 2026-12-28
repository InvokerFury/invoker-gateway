# ADR-0002: OpenSSL as the TLS backend

Status: Accepted by the owner on 2026-12-29. Date: 2026-12-28.

**Context.** Pingora supports OpenSSL, BoringSSL, s2n-tls and rustls. Its Cargo features call rustls "Highly Experimental ... don't rely on it (yet)".

**Decision.** Use OpenSSL, linked dynamically to the distribution's package.

**Why.** Security fixes then arrive through the operating system, which suits RHEL-family and Ubuntu targets.

**Consequences.** One build per distribution version, and TLS features differ with the OpenSSL version. TLS code lives behind an interface in `gateway-proxy` so that rustls can replace it later.
