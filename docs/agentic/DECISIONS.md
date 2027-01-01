# Decisions

| ADR | Title | Status |
|---|---|---|
| [0001](../architecture/adr/0001-data-plane-foundation.md) | Pingora as the data-plane foundation | Accepted |
| [0002](../architecture/adr/0002-tls-backend.md) | OpenSSL as the TLS backend | Accepted |
| [0003](../architecture/adr/0003-waf-integration.md) | WAF runs outside the gateway process | Accepted |
| [0004](../architecture/adr/0004-workspace-growth.md) | Start with three crates | Accepted |
| [0005](../architecture/adr/0005-ambiguous-framing.md) | Reject ambiguous framing from the retained raw request head | Accepted |
| [0006](../architecture/adr/0006-closing-client-connections.md) | How the gateway closes an HTTP/1.1 client connection | Proposed |

Only the owner moves an ADR to `Accepted`.
