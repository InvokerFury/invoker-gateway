# Proxy skeleton

Task IGW-006, spec sections 3.1 to 3.3. Date: 2026-12-29, revised after the first review (SEC-024 to SEC-029). Inputs: [configuration](configuration.md), [path contract](path-normalisation.md), ADR-0001, 0002, 0004, 0005 and 0006 (proposed).

`gateway-proxy` opens one listener, finds the route in the snapshot and forwards the request to a plaintext HTTP/1.1 upstream. **It is for trusted test traffic only** until IGW-008, IGW-009 and IGW-012 to IGW-017 are done.

"Tested" means run with a throwaway proxy on Pingora 0.9.1 and raw sockets. "Read" means found in its source only.

## Crate layout

| File in `crates/gateway-proxy/src` | Content |
|---|---|
| `main.rs` | Binary `invoker-gateway`: arguments, message, exit code |
| `lib.rs` | `pub fn run(config: &Path) -> Result<(), StartError>`, the only public function. No Pingora type is public (ADR-0001) |
| `unenforced.rs` | The refusals and the warning. Later tasks delete from here |
| `tls.rs` | Loads certificate and key (ADR-0002: replaceable) |
| `own_address.rs` | Finds an upstream that is the gateway itself |
| `panics.rs` | The panic hook |
| `proxy.rs` | The `ProxyHttp` implementation |

The only accepted command line is `invoker-gateway --config <file>`. Exit codes: 0 after SIGTERM or SIGINT, 1 if the start fails, 2 for wrong arguments. Messages go to stderr, and a failed write to stderr is ignored.

## Start

Each step ends the start with exit code 1 if it fails. No port is open before step 5, and no upstream is contacted before the first request.

1. **Load** the file with `gateway_config::load`.
2. **Refuse** what this build does not enforce, see below. One line for each setting, with the task, and all of them at once. Also refuse an upstream that is the gateway itself. All of these are `StartError::Refused`.
3. **TLS.** Check that both are regular files, because opening a named pipe would wait forever. Refuse a key file that everyone can write, and warn about one that everyone can read. Read both files, parse them, check that the key fits, offer `h2` and `http/1.1`. The message names the setting (`listeners.tls.private_key`) and never contains OpenSSL's text or the path of the key.
4. **Runtime** and signal handlers.
5. **Bind** once, with the standard library. Pass the socket to Pingora.
6. **Print** the warning, then `listening on <address>`.
7. **Serve** until SIGTERM or SIGINT, then exit at once. Requests in flight are cut; IGW-016 adds draining.

**The gateway as its own upstream** (SEC-025). The start is refused if a routed upstream has the listener's port and the same address. For a listener on `0.0.0.0` or `[::]`, any address of this machine counts. `0.0.0.0` covers IPv4 only. An address belongs to the machine if one of these holds:

- it is a loopback address
- it is its own source address after `connect` on a UDP socket, which sends no packet
- a UDP socket can be bound to it. This finds secondary addresses, which the second test misses (tested with two addresses in one subnet)

With the Linux setting `ip_nonlocal_bind` every address can be bound (tested), and a valid file would be refused. Failover setups use that setting. So the third test is skipped when `/proc/sys/net/ipv4/ip_nonlocal_bind`, or the same file under `ipv6` for IPv6, contains anything but `0`. A missing file counts as `0`. A secondary address is then not found. Neither is an address added later, nor a loop through another proxy. IGW-020 covers all three.

**Permissions** (SEC-029). A key that everyone can read only gives a warning, because Kubernetes mounts secrets that way by default. The messages name the setting, not the path.

**Signals.** SIGTERM or SIGINT before step 4, in the first milliseconds, ends the process by the signal instead of with code 0. That is harmless, because nothing is served yet. SIGHUP and SIGQUIT end it at any time until IGW-016.

**Panics.** A panic hook prints only the file and line, because the message can contain text from Pingora.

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
| `early_request_filter` | HTTP/1.1 with `Transfer-Encoding`: `set_keepalive(None)`. HTTP/1.0: `set_ignore_info_resp(true)`. Pipelining option on (ADR-0006) | The head check becomes the first step (IGW-012), then timeouts (IGW-016) |
| `request_filter` | Reads host and path, asks the router, and answers 400, 404 or 405. Otherwise it stores the route and the upstream target in the context | Header rules before routing (IGW-013), authentication and policy after it |
| `upstream_peer` | Builds the peer from the stored route. Without one: 500. Sets `H1UpgradePolicy::Deny` | TLS (IGW-014), timeouts (IGW-016), upgrades (IGW-017) |
| `upstream_request_filter` | Writes the canonical target with `set_raw_path`. Joins several `Cookie` fields with `; ` | Headers the gateway sets (IGW-013) |
| `upstream_response_filter` | A 101 becomes an error, so the client gets 502. Removes headers meant for one connection | 101 on routes with upgrades (IGW-017), other rules (IGW-019) |
| `response_filter` | HTTP/1.0 client: removes `Transfer-Encoding` and closes after the response | |
| `logging` | Pipelining option off (ADR-0006) | Discard after early answers (IGW-015), log record (IGW-008) |
| `fail_to_proxy` | Answers 502, 400 or 500 | 504 (IGW-016) |

No hook does I/O, takes a lock, or reads the file. The context holds an `Arc<Route>` and one `Vec<u8>` for the target.

**Host.** The bytes of `uri.authority()` if it is set, which happens only with HTTP/2 `:authority`. Otherwise the bytes of the `Host` header. Neither: 400. The result goes to `CanonicalHost::parse`, and a rejection gives 400. HTTP/1.0 without `Host` gets 400 too, because no route can match.

**Path.** `raw_path()`, then `split_target`, then `CanonicalPath::parse`. A rejection gives 400. `uri.path()` is never used. The router gets the `CanonicalPath`, and the target is its text, then `?` and the query bytes if there was one.

**The target is written only in `upstream_request_filter`,** to the copy that goes upstream. `set_raw_path` on the client's request would drop the HTTP/2 authority, from which Pingora makes the `Host` header (read). The other headers, and the spelling of `Host`, still reach the upstream as sent, except those Pingora removes for one connection only. IGW-013 changes that.

**Cookies.** HTTP/2 clients may send several `cookie` fields, and RFC 9113 section 8.2.3 requires joining them for HTTP/1.1. Otherwise two servers can see different sessions. The rule applies to every client protocol.

**Built-in header rules stay in IGW-013,** although `Snapshot::header_action` exists. Removing `X-Forwarded-For` without setting our own, and without the canonical `Host`, gives an upstream less than before and still no protection to rely on. The warning says that they are missing.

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
| HTTP/2 `:path` or query with bytes that are not UTF-8 | **The whole connection closes**, with all its streams. The `h2` library does this before our code runs. A proxy in front that puts several clients on one connection must reject such requests itself |
| HTTP/2 preface on a plaintext port | 400 from Pingora, connection closed |
| `Upgrade: h2c` | Forwarded as an ordinary request without `Upgrade` |

h2c stays off because we never set `HttpServerOptions`.

## Answers of the gateway

All have an empty body, `Content-Length: 0`, `Cache-Control: no-store` and a date. A 405 has `Allow` with the methods of the route. The client never learns why: an unknown host, an unknown path and a near match all give the same 404.

**Every answer made by the gateway closes an HTTP/1.1 connection,** also 404 and 405. The request body may be unread, and it must not become a request. If it is unread, the gateway closes its sending side, discards the rest and drops the connection, all within 2 seconds. `request_filter` then returns an error instead of `true`, see ADR-0006. With HTTP/2 only the stream ends.

There is no `Server` header and no version. **Pingora's own answers have `Server: Pingora`,** without a version, because they are sent before our code runs and the name is a constant. This reveals the library. Removing it needs a fork or an upstream change. The gateway adds no `Via`.

## Responses of the upstream

**Headers for one connection** (SEC-028). Removed: every header named in `Connection`, except `Content-Length` and `Transfer-Encoding`, and always `Connection`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate` and `Upgrade`. Pingora then writes its own `Connection`. `Server`, `Alt-Svc` and `Content-Length` in a 204 pass until IGW-019.

**HTTP/1.0 clients** (SEC-027) get no chunks. The end of the connection ends the body. We keep HTTP/1.0, because proxies and health checks still use it. Such a client cannot tell a complete response from one that the upstream cut, unless it has `Content-Length`. That is a limit of HTTP/1.0. Interim responses such as 100 and 103 are not sent to it (SEC-030, tested), because RFC 9110 section 15.2 forbids them.

**Flushing.** Pingora sends each part of a response without `Content-Length` at once, also over HTTP/1.0 (tested), so server-sent events work. With `Content-Length` it holds small parts back until about 1.5 KB or the end. We accept that: the length was known, so it is not a live stream.

**`Expect: 100-continue`** goes to the upstream, which sends the 100. The connection may close after the final response. We accept that.

## The client during a request

- **Extra bytes** after a complete request do not disturb it and never become part of it. Usually the connection closes after the response. Bytes that are read only after the response are an ordinary next request (ADR-0006). After extra bytes, the gateway does not notice that the client left (SEC-031), until the timeouts of IGW-016.
- **A client that closes its sending side has given up.** The gateway cancels the upstream request and sends no answer (tested). A full close looks the same, and the spec wants cancellation to reach the upstream. So `nc -N` gets no answer. NGINX does the same by default (from memory).

## Upstream failure

- No connection, a broken response or a closed connection before a response header: 502. From IGW-016 on, a timeout while connecting or before the response header gives 504.
- After the response header: HTTP/1.1 closes without a valid end of the body, HTTP/2 resets the stream (tested). `fail_to_proxy` sends nothing then.
- An error of the client connection: nothing if it is dead, otherwise 400. An error in our own code: 500.
- **A 101 always gives 502.** ADR-0005 requires it, but `Deny` alone does it only when the client asked for an upgrade. Without `Upgrade` in the request, HTTP/1.1 clients got the 101, and HTTP/2 clients a 400. The check in `upstream_response_filter` gave 502 in each case (tested).

**No retries: `max_retries` is 1, which means one attempt.** Zero would mean none (read). Pingora's default repeats `GET`, `PUT` and other idempotent methods when a reused connection breaks, and the upstream saw the same `PUT` twice (tested). The spec wants an explicit strategy for that. A retry is always safe only if nothing was sent, and then it does not help with a single address. The cost: if an upstream closes an idle connection at the moment we use it, the client gets 502. Phase 2 can add one retry for `GET` and `HEAD` on a reused connection.

## Logging

The binary installs no logger. Pingora writes through the `log` crate, so nothing it says is printed, whatever `RUST_LOG` contains. Its messages contain targets with queries, and for a malformed header also `Authorization` (tested). Our code prints only at start and stop. So a 502 leaves no trace until IGW-008, whose logger must drop every record that is not the gateway's own, and must not write to stderr on the request path.

## Rules taken from later tasks

They cost a few lines each and are unsafe or misleading to leave out, even for trusted traffic. The same holds for the cookie, HTTP/1.0 and `Connection` rules above:

- `Connection: close` after `Transfer-Encoding` (IGW-012, ADR-0005). A shared proxy in front could mix trusted and other traffic.
- 101 gives 502 (IGW-017, ADR-0005). Otherwise a route without upgrades shows one to the client.
- No text from Pingora in the output (IGW-008). Test traffic carries real credentials too.

The head check and the header rules stay in IGW-012 and IGW-013. They need their own tests, and the warning names them.

## Dependencies

Checked on 2026-12-29. `cargo audit` on the probe (209 packages): no vulnerabilities, and the 3 unmaintained warnings of Phase 0 (`chrono`, `derivative`, `unsafe-libyaml`), all through Pingora.

| Crate | Version | For |
|---|---|---|
| `pingora` | `=0.9.1`, no default features, `proxy`, `openssl` | ADR-0001, ADR-0002 |
| `tokio` | 1.55.1, `rt-multi-thread`, `net`, `signal`, `sync`, `time`, `macros` | Runtime and signals |
| `async-trait` 0.1.95, `bytes` 1.12.2, `parking_lot` 0.12.5 | | Types in Pingora's interfaces |
| Tests only: `h2` 0.4.21, `http` 1.6.0, `openssl` 0.10.83 | | HTTP/2 client, certificates. All already come with Pingora |

`gateway-core` and `gateway-config` get no new dependency.

## Left out

Several listeners, a `--check` option, a default file path, error bodies, `Via`, retries, a warning about certificate expiry, reload, health endpoints, and everything in the "later" column.
