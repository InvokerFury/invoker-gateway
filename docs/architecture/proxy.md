# Proxy skeleton

Task IGW-006, spec sections 3.1 to 3.3. Date: 2026-12-29. Inputs: [configuration](configuration.md), [path contract](path-normalisation.md), ADR-0001, 0002, 0004 and 0005.

`gateway-proxy` opens one listener, finds the route in the snapshot and forwards the request to a plaintext HTTP/1.1 upstream. **It is for trusted test traffic only** until IGW-008, IGW-009 and IGW-012 to IGW-017 are done.

"Tested" means run with a throwaway proxy on Pingora 0.9.1 and raw sockets. "Read" means found in its source only.

## Crate layout

| File in `crates/gateway-proxy/src` | Content |
|---|---|
| `main.rs` | Binary `invoker-gateway`: arguments, message, exit code |
| `lib.rs` | `pub fn run(config: &Path) -> Result<(), StartError>`, the only public function. No Pingora type is public (ADR-0001) |
| `unenforced.rs` | The refusals and the warning. Later tasks delete from here |
| `tls.rs` | Loads certificate and key (ADR-0002: replaceable) |
| `proxy.rs` | The `ProxyHttp` implementation |

The only accepted command line is `invoker-gateway --config <file>`. Exit codes: 0 after SIGTERM or SIGINT, 1 if the start fails, 2 for wrong arguments. Messages go to stderr, and a failed write to stderr is ignored.

## Start

Each step ends the start with exit code 1 if it fails. No port is open before step 5, and no upstream is contacted before the first request.

1. **Load** the file with `gateway_config::load`.
2. **Refuse** what this build does not enforce, see below. One line for each setting, with the task, and all of them at once.
3. **TLS.** Read both files, parse them, check that the key fits, offer `h2` and `http/1.1`. The message names the setting (`listeners.tls.private_key`) and never contains OpenSSL's text or the path of the key.
4. **Runtime** and signal handlers.
5. **Bind** once, with the standard library. Pass the socket to Pingora.
6. **Print** the warning, then `listening on <address>`.
7. **Serve** until SIGTERM or SIGINT, then exit at once. Requests in flight are cut; IGW-016 adds draining.

**We do not use `TlsSettings::intermediate`.** With a certificate that does not fit the key it returns success, and only `check_private_key` shows the error. With an encrypted key it asks for the passphrase (both tested). So we use the same Mozilla profile through `SslAcceptor::mozilla_intermediate_v5`, set the certificate, its chain and the key ourselves, call `check_private_key`, and answer a passphrase request with nothing. TLS 1.2 and 1.3 work, 1.1 does not (tested).

**We do not use Pingora's `Server`.** We run its listening service on our own Tokio runtime, about 10 lines (tested). `Server` would bring:

- a process that stays alive without a listener when the bind fails (tested), after 30 attempts in 30 seconds if the port is in use (read)
- on SIGQUIT, sending the listening socket to whoever listens on `/tmp/pingora_upgrade.sock` (read)
- one worker thread, and a wait of 5 minutes after SIGTERM, also when idle, by default (read; still running after 3 seconds, tested)

The cost: draining is our code in IGW-016, and a restart without downtime needs its own design.

### Refusals

The table is in [configuration.md](configuration.md#settings-that-are-not-enforced-yet). Each field of `Limits` and `Timeouts` is compared with its default and named if it differs. After that both structs are compared as a whole, so a field added later is refused even if nobody added it here. For routes and upstreams the message names the first one found.

The warning says that the build is not safe for untrusted traffic and lists: limits and timeouts (IGW-016), head check (IGW-012), header rules (IGW-013), early responses (IGW-015), request logs (IGW-008).

## One request

| Pingora hook | What it does | What comes later |
|---|---|---|
| Before any hook | Pingora parses the head. It answers 400 or 405 itself in the cases below | |
| `init_downstream_modules` | Adds nothing. The default would add a compression module | Response-complete module (IGW-015) |
| `early_request_filter` | HTTP/1.1 with `Transfer-Encoding`: `set_keepalive(None)` | The head check becomes the first step (IGW-012), then timeouts (IGW-016) |
| `request_filter` | Reads host and path, asks the router, and answers 400, 404 or 405. Otherwise it stores the route and the upstream target in the context | Header rules before routing (IGW-013), authentication and policy after it |
| `upstream_peer` | Builds the peer from the stored route. Without one: 500. Sets `H1UpgradePolicy::Deny` | TLS (IGW-014), timeouts (IGW-016), upgrades (IGW-017) |
| `upstream_request_filter` | Writes the canonical target with `set_raw_path` | Headers the gateway sets (IGW-013) |
| `upstream_response_filter` | A 101 becomes an error, so the client gets 502 | Allowed on routes with upgrades (IGW-017) |
| `fail_to_proxy` | Answers 502, 400 or 500 | 504 (IGW-016) |

No hook does I/O, takes a lock, or reads the file. The context holds an `Arc<Route>` and one `Vec<u8>` for the target.

**Host.** The bytes of `uri.authority()` if it is set, which happens only with HTTP/2 `:authority`. Otherwise the bytes of the `Host` header. Neither: 400. The result goes to `CanonicalHost::parse`, and a rejection gives 400. HTTP/1.0 without `Host` gets 400 too, because no route can match.

**Path.** `raw_path()`, then `split_target`, then `CanonicalPath::parse`. A rejection gives 400. `uri.path()` is never used. The router gets the `CanonicalPath`, and the target is its text, then `?` and the query bytes if there was one.

**The target is written only in `upstream_request_filter`,** to the copy that goes upstream. `set_raw_path` on the client's request would drop the HTTP/2 authority, from which Pingora makes the `Host` header (read). The other headers, and the spelling of `Host`, still reach the upstream as sent, except those Pingora removes for one connection only. IGW-013 changes that.

### What Pingora does with host and target (tested)

| Request | Result |
|---|---|
| Several `Host` headers, also equal ones; user name in `Host` | 400 from Pingora |
| `http://h/a`, `Host` equal to `h` | Reaches our code unchanged, 400 `NotOriginForm` |
| `http://h/a`, another `Host` | 400 from Pingora |
| Query with bytes that are not UTF-8 | 400 from Pingora |
| `CONNECT` | 405 from Pingora, without `Allow` |
| HTTP/2 with differing `Host` and `:authority`, or neither (the latter read) | 400 from Pingora |
| HTTP/2 `:path` without a leading `/`, other than `*` | Stream reset |
| HTTP/2 preface on a plaintext port | 400 from Pingora, connection closed |
| `Upgrade: h2c` | Forwarded as an ordinary request without `Upgrade` |

h2c stays off because we never set `HttpServerOptions`.

## Answers of the gateway

All have an empty body, `Content-Length: 0`, `Cache-Control: no-store` and a date. A 405 has `Allow` with the methods of the route. The client never learns why: an unknown host, an unknown path and a near match all give the same 404.

**Every answer made by the gateway closes an HTTP/1.1 connection,** also 404 and 405. The request body may be unread, and ADR-0005 forbids reading on. With HTTP/2 only the stream ends.

There is no `Server` header and no version. **Pingora's own answers have `Server: Pingora`,** without a version, because they are sent before our code runs and the name is a constant. This reveals the library. Removing it needs a fork or an upstream change. The `Server` header of an upstream is passed on like its other headers; response header rules are a later task. The gateway adds no `Via`.

## Upstream failure

- No connection, a broken response or a closed connection before a response header: 502.
- After the response header: HTTP/1.1 closes without a valid end of the body, HTTP/2 resets the stream (tested). `fail_to_proxy` sends nothing then.
- An error of the client connection: nothing if it is dead, otherwise 400. An error in our own code: 500.
- **A 101 always gives 502.** ADR-0005 requires it, but `Deny` alone does it only when the client asked for an upgrade. Without `Upgrade` in the request, HTTP/1.1 clients got the 101, and HTTP/2 clients a 400. The check in `upstream_response_filter` gave 502 in each case (tested).

**No retries: `max_retries` is 1, which means one attempt.** Zero would mean none (read). Pingora's default repeats `GET`, `PUT` and other idempotent methods when a reused connection breaks, and the upstream saw the same `PUT` twice (tested). The spec wants an explicit strategy for that. A retry is always safe only if nothing was sent, and then it does not help with a single address. The cost: if an upstream closes an idle connection at the moment we use it, the client gets 502. Phase 2 can add one retry for `GET` and `HEAD` on a reused connection.

## Logging

The binary installs no logger. Pingora writes through the `log` crate, so nothing it says is printed, whatever `RUST_LOG` contains. Its messages contain targets with queries, and for a malformed header also `Authorization` (tested). Our code prints only at start and stop. So a 502 leaves no trace until IGW-008, whose logger must drop every record that is not the gateway's own, and must not write to stderr on the request path.

## Rules taken from later tasks

They cost a few lines each and are unsafe or misleading to leave out, even for trusted traffic:

- `Connection: close` after `Transfer-Encoding` (IGW-012, ADR-0005). A shared proxy in front could mix trusted and other traffic.
- 101 gives 502 (IGW-017, ADR-0005). Otherwise a route without upgrades shows one to the client.
- No text from Pingora in the output (IGW-008). Test traffic carries real credentials too.

The head check and the header rules stay in IGW-012 and IGW-013. They need their own tests, and the warning names them.

## Dependencies

Checked on 2026-12-29. `cargo audit` on the probe (209 packages): no vulnerabilities, and the 3 unmaintained warnings of Phase 0 (`chrono`, `derivative`, `unsafe-libyaml`), all through Pingora.

| Crate | Version | For |
|---|---|---|
| `pingora` | `=0.9.1`, no default features, `proxy`, `openssl` | ADR-0001, ADR-0002 |
| `tokio` | 1.55.1, `rt-multi-thread`, `net`, `signal`, `sync`, `macros` | Runtime and signals |
| `async-trait` 0.1.95, `bytes` 1.12.2, `parking_lot` 0.12.5 | | Types in Pingora's interfaces |
| Tests only: `h2` 0.4.21, `http` 1.6.0, `openssl` 0.10.83 | | HTTP/2 client, certificates. All already come with Pingora |

`gateway-core` and `gateway-config` get no new dependency.

## Left out

Several listeners, a `--check` option, a default file path, error bodies, `Via`, rules for response headers, retries, warning about certificate expiry or key file permissions, reload, health endpoints, and everything in the "later" column.
