# Configuration

Task IGW-005, spec sections 3.1 to 3.3, 6.4, 6.6 and 8.2. Date: 2026-12-29.

One TOML file describes the gateway. `gateway-config` checks all of it and compiles it into an immutable snapshot, or returns errors with their location. There is no partial result.

**Why TOML.** It has comments, explicit types, no aliases or anchors, and duplicate keys are always an error. The `toml` crate gives a position for each error and each value. JSON has no comments. YAML has more ways to be misread: `010` became the number 10 in a test with `serde-saphyr` 3.2.0, and `serde_yaml` is no longer maintained.

## Example

```toml
version = 1
[[listeners]]
address = "0.0.0.0:8443"
tls = { certificate = "/etc/invoker/tls/api.crt", private_key = { file = "/etc/invoker/tls/api.key" } }
[limits]      # optional, as is every field in it
max_body_bytes = 10485760
[timeouts]    # optional, as is every field in it
client_read_ms = 30000
shutdown_s = 30
[headers]     # optional, adds to the built-in lists
remove = ["X-Internal-User"]
allow = ["api_key"]
[[upstreams]]
name = "orders"
address = "10.20.0.15:8443"
protocol = "http2"
tls = { server_name = "orders.internal.example", ca_file = "/etc/invoker/tls/internal-ca.pem" }
[[upstreams]]
name = "sidecar"
address = "127.0.0.1:9000"
allow_address_classes = ["loopback"]
plaintext = true
[[routes]]
name = "orders"
hosts = ["api.example.com"]
match = "prefix"
path = "/v1/orders"
methods = ["GET", "HEAD", "POST"]
upstream = "orders"
[[routes]]
name = "events"
hosts = ["api.example.com", "events.example.com"]
match = "exact"
path = "/v1/events"
upstream = "sidecar"
upgrade = true
```

## Fields

Unknown fields, duplicate keys and wrong types are errors everywhere. Numbers are integers, and a value outside its bounds is an error, never adjusted. The unit is part of the name.

| Field | Type | Default | Bounds and rejections |
|---|---|---|---|
| `version` | integer | required | Only `1`. Checked first, so a newer file gives "unsupported version", not "unknown field" |
| `listeners` | tables | required | Exactly 1 for now. It is a list so that a second one does not change the format |
| `listeners.address` | IP and port | required | IP literal, IPv6 in brackets without a zone. Port 0 rejected |
| `listeners.tls.certificate` | file path | required in `tls` | See "File paths" below |
| `listeners.tls.private_key` | secret reference | required in `tls` | A plain string is rejected |
| `listeners.plaintext`, `upstreams.plaintext` | boolean | none | Exactly one of `tls` or `plaintext = true`. `false` is rejected |
| `limits.max_header_bytes` | integer | 32768 | 1024 to 262144, request line and headers together |
| `limits.max_header_count` | integer | 100 | 1 to 256, Pingora's own maximum |
| `limits.max_body_bytes` | integer | 10485760 | 1 to 1099511627776. No value means "unlimited" |
| `timeouts.client_read_ms`, `client_write_ms` | integer | 30000 | 100 to 600000, for each read or write |
| `timeouts.client_keepalive_s` | integer | 60 | 1 to 3600 |
| `timeouts.upstream_connect_ms` | integer | 5000 | 100 to 60000, including the TLS handshake |
| `timeouts.upstream_read_ms`, `upstream_write_ms`, `upstream_idle_ms` | integer | 60000 | 100 to 3600000 |
| `timeouts.upgrade_idle_ms` | integer | 3600000 | 1000 to 86400000, and not below `client_read_ms` |
| `timeouts.shutdown_s` | integer | 30 | 1 to 3600 |
| `headers.reject`, `remove`, `allow` | header names | empty | At most 64 each, see "Headers" |
| `upstreams` | tables | required | 1 to 1000 |
| `upstreams.name`, `routes.name` | text | required | 1 to 63 of `a-z`, `0-9`, `-`, not starting with `-`. Unique in its list |
| `upstreams.address` | IP and port | required | See "Upstream addresses" |
| `upstreams.allow_address_classes` | list | empty | `loopback`, `link-local`, `metadata`. A class the address is not in is rejected |
| `upstreams.protocol` | text | `http1` | `http1` or `http2`. `http2` needs `tls` |
| `upstreams.tls.server_name` | DNS name | required in `tls` | Rules of "Hosts", but no IP address |
| `upstreams.tls.ca_file` | file path | system CAs | When set, only these CAs are trusted |
| `routes` | tables | required | 1 to 10000, and at most 1000 per host |
| `routes.hosts` | list of hosts | required | 1 to 16, no duplicates |
| `routes.match` | text | required | `exact` or `prefix` |
| `routes.path` | path | required | At most 1024 bytes, canonical, see "Routes" |
| `routes.methods` | list | see "Routes" | 1 to 16, no duplicates |
| `routes.upstream` | name | required | Must exist |
| `routes.upgrade` | boolean | `false` | `true` needs `GET` in `methods` and an `http1` upstream |

`server_name` is required because Pingora 0.9.1 switches certificate verification **off** when the name is empty. No setting turns verification off. There is also no setting for h2c: it stays off, and HTTP/2 is offered through TLS only.

**File paths and secret references.** Paths are absolute, 1 to 4096 bytes, without control characters. `compile` does not open them, so it needs no access to keys and its result depends only on the file. `gateway-proxy` reads them at start and refuses to start if that fails. A secret is always a table that says where the value is, so far only `{ file = "/path" }`. A pasted PEM key is rejected: as a string it is the wrong type, and as a path it has line breaks. `Debug` of a reference prints only its kind.

## Upstream addresses

An address is an IP literal with a port. Host names are rejected: a check now would say nothing about a later DNS answer, and Pingora's `HttpPeer::new` resolves names with a blocking call and panics on failure. DNS comes with its own task and a check at connect time.

| Address | Rule |
|---|---|
| Port 0, `0.0.0.0/8`, `::`, multicast (`224.0.0.0/4`, `ff00::/8`), `240.0.0.0/4`, IPv6 link-local `fe80::/10`, any zone (`%2`) | Always rejected |
| IPv4 inside IPv6: `::/96` other than `::` and `::1`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32` | Always rejected, write the IPv4 address |
| `metadata`: `169.254.169.254`, `fd00:ec2::254`, `fd20:ce::254`, `100.100.100.200`, `168.63.129.16` | Rejected unless that class is allowed |
| `loopback`: `127.0.0.0/8`, `::1`; `link-local`: the rest of `169.254.0.0/16` | Rejected unless that class is allowed |
| Everything else, including private ranges | Accepted, because APIs normally run there |

`metadata` is checked first, so allowing `link-local` does not allow it. The person who writes the file can also write the exception. That is enough while the file belongs to the operator. When other people edit upstreams (Phase 7), the exceptions must move to a place they cannot change. Not checked: whether an upstream address is the gateway itself, which would loop.

## Hosts

`CanonicalHost::parse` in `gateway-core` handles the request's host and the configured one, so they cannot differ. It takes a name or IP, optionally with a port. ASCII letters become lower case, and one trailing dot is removed. The port must be 1 to 5 digits and at most 65535, and is then ignored, because the port outside can differ from the listener's.

A name has labels of 1 to 63 letters, digits, `-` or `_`, not starting or ending with `-`, and at most 253 bytes. If the last label is all digits or starts with `0x`, the whole must be an IPv4 address in the usual form. `127.1` and `0177.0.0.1` are rejected. An IPv6 address is in brackets, has no zone, and gets its shortest form. Everything else is rejected: empty, non-ASCII, `%`, `@`, spaces, a second trailing dot. A configured host must already be in this form and have no port, otherwise the error shows the right form. International names are written as `xn--…`; the gateway does not convert them. Hosts match exactly. There is no wildcard and no default host, so an unknown host gives 404.

## Routes

A route path must be canonical, see the [path contract](path-normalisation.md). The lookup has three steps, and none falls back to a wider route:

1. **Host.** Only the routes of that host count.
2. **Path.** The longest match wins, then exact over prefix. If a route that would win over it is a near match, there is no route.
3. **Method.** If the route found does not list the method, the answer is 405 with an `Allow` header. The request never continues to another route.

Step 2 is one pass over the host's routes, longest path first and exact before prefix. The first near match that is not a match is remembered. At the first match, the result is that route, unless the remembered one is longer, or has the same length and is exact while the match is a prefix. Stopping at the first near match would be wrong: with exact `/a/` and `/a.`, a request for `/a.` must select `/a.`.

Per host, two routes conflict when their paths are equal after removing one trailing `/` and ignoring ASCII case. The one exception is an exact and a prefix route with the identical path. Two routes for the same path with different methods conflict too. Methods are upper case, 1 to 32 of `A-Z` and `-`. Without `methods`, a route accepts `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS`. `GET` does not include `HEAD`. `CONNECT` and `TRACE` are rejected.

## Headers

The snapshot holds the header rules of the path contract, so one tested function decides and `gateway-proxy` only applies it. Names are compared without case and with `_` equal to `-`. Two entries are added to the built-in removal list: `X-Consumer-*`, reserved for the identity headers of the gateway, and `X-Real-IP`. Configured names are 1 to 64 characters of an HTTP token. `allow` takes only names that rule 3 of the contract would remove, such as `api_key`, and allows exactly that spelling, in any case. A name equal to one in `reject`, `remove`, a built-in list or a header the gateway sets is an error. No list may contain `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, `Keep-Alive`, `Proxy-Connection` or `Expect`. So `content_length` cannot be allowed.

## Interfaces

`gateway-core` gets what the policy engine will also need, because ADR-0004 lets that depend on nothing else. `gateway-config` holds validation, the snapshot and the router, which only the snapshot uses.

```rust
// gateway-core
pub struct CanonicalHost<'a>(/* private Cow<'a, str> */);
impl<'a> CanonicalHost<'a> { // and as_str(), as for CanonicalPath
    pub fn parse(authority: &'a [u8]) -> Result<Self, HostRejection>;
}
pub enum MatchKind { Exact, Prefix }
pub struct PathPattern { /* private */ }
impl PathPattern { // and matches(), nearly_matches(), each with a &CanonicalPath
    pub fn new(kind: MatchKind, path: &CanonicalPath<'_>) -> Result<Self, PatternError>; // a prefix must not end in `/`, except `/`
}

// gateway-config
pub fn load(path: &Path) -> Result<Snapshot, LoadError>;      // reads the file, then compile
pub fn compile(source: &[u8]) -> Result<Snapshot, ConfigErrors>; // no I/O, no DNS, no environment
impl Snapshot { // and listener(), limits(), timeouts()
    pub fn header_action(&self, name: &str) -> HeaderAction;  // Forward, Remove, Reject
    pub fn route(&self, host: &CanonicalHost<'_>, method: &str, path: &CanonicalPath<'_>) -> Lookup<'_>;
}
pub enum Lookup<'s> {
    Route(&'s Arc<Route>),             // holds Arc<Upstream> and the upgrade setting
    MethodNotAllowed(&'s Arc<Route>),
    NoRoute(NoRoute),                  // UnknownHost, NoPath, NearMatch: all 404, the reason is for logs
}
```

- **Data flow.** File, size check, parse, version, types, validation, snapshot. `gateway-proxy` holds it as `Arc<Snapshot>`. Requests only read it: no lock, no I/O, no allocation. Replacing it while running is a later task.
- **Cost of a lookup.** Binary search over the hosts, then at most one comparison per route of that host. In a throwaway loop, 1000 short paths took about 8 µs and 1000 paths sharing 2000 bytes about 194 µs, which is why routes per host and path length have limits. The gateway itself is not measured.
- **Same file, same snapshot.** `Snapshot` implements `PartialEq`, and uses sorted lists instead of hash maps, so its `Debug` output is stable too. The order of routes in the file does not affect lookups.

## Errors

- Syntax, unknown fields and wrong types stop at the first error. Validation then reports up to 100 errors, sorted by position. Each has a line and a column, starting at 1 and counted in characters. A missing field points to its table. A conflict names both routes and both lines. An invalid file at start means the gateway does not start.
- **Values are never printed**, except names, hosts and canonical paths that passed their character check. `toml`'s own `Display` prints the source line, and its type errors contain the value (`invalid type: string "hunter2"`). So `Display` and the source are never used. Of the type errors only `unknown field` and `missing field` are passed on; any other becomes "wrong type". Field names are escaped and cut at 64 characters.

## Dependencies

Checked on 2026-12-29 with a throwaway crate. `cargo audit` found nothing in the 17 packages.

- `toml` 1.2.3 or later 1.x, without default features, with `std`, `parse` and `serde`. Released 2026-11-25, MIT or Apache-2.0. Versions before 1.2.3 have known stack overflows ([change log](https://github.com/toml-rs/toml/blob/main/crates/toml/CHANGELOG.md)).
- `serde` 1.0.230 with `derive`, MIT or Apache-2.0.
- **Hostile files.** `load` reads at most 1 MiB. `toml` stops at 80 levels, but dotted keys inside nested inline tables multiply that to about 6400. A file of 12 KB then overflowed a 2 MiB stack in a debug build of 1.2.3 and **aborted the process**; 4 MiB was too little and 8 MiB was enough. A release build passed with 2 MiB. So `compile` parses, converts and drops the parsed tree on its own thread with a 16 MiB stack, and a failure to start that thread is an error.

## Left out

Several listeners, route-to-listener binding, wildcard and default hosts, regex, header and query matching, rewrites, limits per route, upstream pools, DNS, health checks, client certificates, secrets from the environment or a secret manager, trusted proxies, TLS version settings, splitting the file, reload, signatures and a content hash. Not checked: the metadata addresses other than the AWS ones ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.md)) are from memory.
