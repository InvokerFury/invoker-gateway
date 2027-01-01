# Configuration

Task IGW-005, spec sections 3.1 to 3.3, 6.4, 6.6 and 8.2. Date: 2026-12-29, revised the same day after the first review (SEC-016 to SEC-021).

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

Unknown fields, duplicate keys and wrong types are errors everywhere. Numbers are integers, and a value outside its bounds is an error, never adjusted. The unit is part of the name. Every TOML spelling of an integer is accepted, such as `0x400` or `1_024`, because its value is not ambiguous. A table must be written as a table: `serde` would also fill one from an array, such as `limits = [1024]`, and that is rejected as a wrong type.

| Field | Type | Default | Bounds and rejections |
|---|---|---|---|
| `version` | integer | required | Only `1`. Checked before all other content, so a newer file gives "unsupported version", not "unknown field". A syntax error or a duplicate key comes earlier, because the version cannot be read reliably from a file that does not parse |
| `listeners` | tables | required | Exactly 1 for now. It is a list so that a second one does not change the format |
| `listeners.address` | IP and port | required | IP literal, IPv6 in brackets without a zone. Rejected: port 0, `224.0.0.0/3` (multicast, reserved and broadcast), also written as `::ffff:0:0/96`, and `ff00::/8`. Any other address that the host does not have fails at start |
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
| `timeouts.request_total_ms` | integer | 300000 | 1000 to 86400000, see "Total request time" |
| `timeouts.upgrade_idle_ms` | integer | 3600000 | 1000 to 86400000, and not below `client_read_ms` |
| `timeouts.shutdown_s` | integer | 30 | 1 to 3600 |
| `headers.reject`, `remove`, `allow` | header names | empty | At most 64 each, see "Headers" |
| `upstreams` | tables | required | 1 to 1000 |
| `upstreams.name`, `routes.name` | text | required | 1 to 63 of `a-z`, `0-9`, `-`, not starting with `-`. Unique in its list |
| `upstreams.address` | IP and port | required | See "Upstream addresses" |
| `upstreams.allow_address_classes` | list | empty | `loopback`, `link-local`, `metadata`. A class the address is not in is rejected |
| `upstreams.protocol` | text | `http1` | `http1` or `http2`. `http2` needs `tls` |
| `upstreams.tls.server_name` | DNS name | required in `tls` | Rules of "Hosts", but no IP address and no `_` |
| `upstreams.tls.ca_file` | file path | system CAs | When set, only these CAs are trusted |
| `routes` | tables | required | 1 to 10000, and at most 1000 per host |
| `routes.hosts` | list of hosts | required | 1 to 16, no duplicates |
| `routes.match` | text | required | `exact` or `prefix` |
| `routes.path` | path | required | At most 1024 bytes, canonical, see "Routes" |
| `routes.methods` | list | see "Routes" | 1 to 16, no duplicates |
| `routes.upstream` | name | required | Must exist |
| `routes.upgrade` | boolean | `false` | `true` needs `GET` in `methods` and an `http1` upstream |

`server_name` is required because Pingora 0.9.1 switches certificate verification **off** when the name is empty. It has no `_`, because for `a_b.example.com` Pingora also accepts a certificate for `a-b.example.com`, which can belong to someone else (`replace_leftmost_underscore` in `pingora-core` `src/connectors/tls/mod.rs`). No setting turns verification off. There is also no setting for h2c: it stays off, and HTTP/2 is offered through TLS only.

**Total request time.** `request_total_ms` limits one request, however much data keeps flowing. The other timeouts only limit a single wait, so a peer that sends one byte at a time never reaches them.

- It starts when the request head is complete and ends when the last byte of the response is sent. The time to read the head has its own limit in IGW-016.
- When it ends, the gateway cancels the upstream request. Without a response header sent so far, the client gets 504. Otherwise the connection closes, or the stream is reset with HTTP/2, so that the client cannot take a cut response for a whole one.
- **Streaming counts.** Large downloads, server-sent events and long gRPC streams end after 5 minutes unless the operator raises the value, to at most 24 hours. There is no "unlimited" and no value per route yet.
- **Upgrades:** it covers the handshake and stops with the 101. From then on only `upgrade_idle_ms` applies.
- The shortest limit wins, also `shutdown_s`. So a total below another timeout is not an error.

Pingora 0.9.1 has no setting for this. IGW-016 finds out how to enforce it.

**File paths and secret references.** Paths are absolute, 1 to 4096 bytes, without control characters. `compile` does not open them, so it needs no access to keys and its result depends only on the file. `gateway-proxy` reads them at start and refuses to start if that fails. Certificate and key must be regular files, and a key that everyone can write is refused, see [proxy.md](proxy.md#start). A secret is always a table that says where the value is, so far only `{ file = "/path" }`. A pasted PEM key is rejected: as a string it is the wrong type, and as a path it has line breaks. `Debug` of a reference prints only its kind.

## Upstream addresses

An address is an IP literal with a port. Host names are rejected: a check now would say nothing about a later DNS answer, and Pingora's `HttpPeer::new` resolves names with a blocking call and panics on failure. DNS comes with its own task and a check at connect time.

| Address | Rule |
|---|---|
| Port 0, `0.0.0.0/8`, `::`, multicast (`224.0.0.0/4`, `ff00::/8`), `240.0.0.0/4`, IPv6 link-local `fe80::/10`, any zone (`%2`) | Always rejected |
| IPv4 inside IPv6: `::/96` other than `::` and `::1`, `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16`, `2001::/32`, and ISATAP: any address whose fifth and sixth groups are `0:5efe` or `200:5efe` | Always rejected, write the IPv4 address |
| `metadata`: see the next table | Rejected unless that class is allowed |
| `loopback`: `127.0.0.0/8`, `::1`; `link-local`: the rest of `169.254.0.0/16` | Rejected unless that class is allowed |
| Everything else, including private ranges | Accepted, because APIs normally run there |

The class `metadata` holds the addresses where cloud platforms hand out credentials, instance data or agent settings. The linked pages confirm them. For Scaleway that is the cloud-init documentation, not the provider's own:

| Platform | Addresses |
|---|---|
| Several, among them AWS, Google and Oracle | `169.254.169.254` |
| AWS instances | [`fd00:ec2::254`](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.md) |
| AWS containers | [`169.254.170.2`](https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html) (ECS), [`169.254.170.23` and `fd00:ec2::23`](https://docs.aws.amazon.com/en_us/eks/latest/userguide/pod-identities.html) (EKS) |
| Google | [`fd20:ce::254`](https://docs.cloud.google.com/compute/docs/metadata/querying-metadata) |
| Azure | [`168.63.129.16`](https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16), the platform's agent endpoint |
| Alibaba | [`100.100.100.200`](https://alibabacloud.com/help/en/ecs/overview-of-ecs-instance-metadata) |
| Oracle | [`fd00:c1::a9fe:a9fe`](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm), [`192.0.0.192`](https://docs.oracle.com/en/cloud/iaas/compute-iaas-cloud/stcsg/retrieving-instance-metadata.html) (classic) |
| Google Kubernetes Engine | [`169.254.169.252`](https://docs.cloud.google.com/kubernetes-engine/docs/troubleshooting/authentication) |
| Scaleway | [`169.254.42.42` and `fd00:42::42`](https://docs.cloud-init.io/en/26.1/reference/datasources/scaleway.html) |

The list is not complete. Tencent documents only a host name, for example. An unlisted address in `169.254.0.0/16` still needs `link-local`, but one in a private range is accepted.

`metadata` is checked first, so allowing `link-local` does not allow it. The person who writes the file can also write the exception. That is enough while the file belongs to the operator. When other people edit upstreams (Phase 7), the exceptions must move to a place they cannot change. `compile` does not check whether an upstream is the gateway itself, because that depends on the machine. `gateway-proxy` does at start, see [proxy.md](proxy.md#start).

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

The snapshot holds the header rules of the path contract, so one tested function decides and `gateway-proxy` only applies it. Names are compared without case and with `_` equal to `-`. These entries are part of the built-in removal list: `X-Consumer-*`, reserved for the identity headers of the gateway, and the client address headers of rule 2, such as `X-Real-IP`. The built-in lists cannot know every header an upstream trusts. Operators add theirs to `remove`, for example `X-Remote-User`.

Configured names are 1 to 64 characters of an HTTP token, without `*`. There are no wildcards, and `X-Internal-*` would otherwise protect nothing without an error. `allow` takes only names that rule 3 of the contract would remove, such as `api_key`, and allows exactly that spelling, in any case. A name equal to one in `reject`, `remove`, a built-in list or a header the gateway sets is an error. No list may contain `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, `Keep-Alive`, `Proxy-Connection` or `Expect`. So `content_length` cannot be allowed.

**The checks of the file compare more strictly than the check of a request.** They treat every character other than a letter or digit as `-`, because some servers turn all of them into `_`. So `allow` rejects `x.forwarded.for` and `content.length`. With this comparison no name may appear twice, neither in one list nor in two. The error is at the entry in `allow` if one is involved, otherwise at the second name in the file.

Repeating a built-in name is accepted where the gateway does what the file says, so a file stays valid when a later version adds that name to the built-in list. `remove = ["X-Real-IP"]` changes nothing. `reject = ["X-Forwarded-For"]` gives 400 instead of removing it, also for every request that comes through a proxy which sets it. But `remove = ["X-HTTP-Method"]` is an error, because the header still gives 400.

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
impl Snapshot { // and listener(), limits(), timeouts(), has_configured_headers()
    pub fn routes(&self) -> impl Iterator<Item = &Arc<Route>>;   // added by IGW-006, once per host of a route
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

## Settings that are not enforced yet

IGW-006 builds the proxy, and IGW-012 to IGW-017 add the rest. Until then `gateway-proxy` refuses to start, before it opens a port, when the snapshot asks for something it would ignore. The error names the setting and the task.

| Setting | Refused until |
|---|---|
| Any name in `headers.reject`, `remove` or `allow` | IGW-013 |
| A route whose upstream has `tls`, which includes every `http2` upstream | IGW-014 |
| A value in `limits` or `timeouts` that differs from its default | IGW-016, `upgrade_idle_ms` IGW-017 |
| A route with `upgrade = true` | IGW-017 |

The snapshot does not record whether a value was written or is the default, so a written default is accepted. The defaults are not enforced either. So every start logs a warning that this build is not safe for untrusted traffic, with a list of what is not enforced yet. Each task removes its own row and check. `compile` accepts all of these settings, because the file is valid. An upstream that no route uses is not in the snapshot and is not checked here.

For this, IGW-006 adds to `gateway-config`:

- `Snapshot::routes`, for the checks of upstreams and upgrades. A route with several hosts appears once for each.
- `Default` for `Limits` and `Timeouts`. Validation takes its defaults from there, so each number exists once.
- `Snapshot::has_configured_headers() -> bool`, true if any of the three lists has a name. IGW-013 removes it again.

How the proxy uses them is in [proxy.md](proxy.md).

## Errors

- Syntax, unknown fields and wrong types stop at the first error. Validation then reports up to 100 errors, sorted by position. Each has a line and a column, starting at 1 and counted in characters. A missing field points to its table. A conflict names both routes and both lines. An invalid file at start means the gateway does not start.
- **Values are never printed**, except names, hosts and canonical paths that passed their character check. `toml`'s own `Display` prints the source line, and its type errors contain the value (`invalid type: string "hunter2"`). So `Display` and the source are never used. Of the type errors only `unknown field` and `missing field` are passed on; any other becomes "wrong type". Field names are escaped and cut at 64 characters.

## Dependencies

Checked on 2026-12-29 with a throwaway crate. `cargo audit` found nothing in the 17 packages.

- `toml` 1.2.3 or later 1.x, without default features, with `std`, `parse` and `serde`. Released 2026-11-25, MIT or Apache-2.0. Versions before 1.2.3 have known stack overflows ([change log](https://github.com/toml-rs/toml/blob/main/crates/toml/CHANGELOG.md)).
- `serde` 1.0.230 with `derive`, MIT or Apache-2.0.
- **Hostile files.** `load` reads at most 1 MiB. `toml` stops at 80 levels, but dotted keys inside nested inline tables multiply that to about 6400. A file of 12 KB then overflowed a 2 MiB stack in a debug build of 1.2.3 and **aborted the process**; 4 MiB was too little and 8 MiB was enough. A release build passed with 2 MiB. So `compile` parses, converts and drops the parsed tree on its own thread with a 16 MiB stack, and a failure to start that thread is an error.
- **Memory.** The parser can use far more memory than the file has bytes. A useful file of 770 KB with 10000 routes peaked at 30 MB in a release build, but a hostile one of 1 MiB at about 600 MB. We keep the limit of 1 MiB. A limit of 256 KiB would still allow about 140 MB and leave room for only about 1700 routes of normal length. A check before parsing would need a second reader of TOML. The operator owns the file, and running out of memory at start only means that the gateway does not start. **This must be solved before** a file can come from anyone else (Phase 7) or be loaded while the gateway serves requests, whichever is first.

## Left out

Several listeners, route-to-listener binding, wildcard and default hosts, regex, header and query matching, rewrites, limits and timeouts per route, upstream pools, DNS, health checks, client certificates, secrets from the environment or a secret manager, trusted proxies, TLS version settings, splitting the file, reload, signatures and a content hash.
