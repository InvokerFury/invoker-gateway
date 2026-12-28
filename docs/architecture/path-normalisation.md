# Path normalisation contract

Task IGW-004, spec sections 3.2 and 6.1. Date: 2026-12-28, revised the same day after the security review (SEC-001 to SEC-007).

The router, the policy engine and the upstream all use the same canonical path. Where two servers could read a path differently, the gateway rejects it. It rewrites only percent-encoding, and only when one result is possible.

## Public API of `gateway-core`

```rust
pub const MAX_PATH_LEN: usize = 8192; // bytes, before normalisation

pub struct CanonicalPath<'a>(/* private Cow<'a, str> */);
impl<'a> CanonicalPath<'a> {
    pub fn parse(path: &'a [u8]) -> Result<Self, PathRejection>;
    pub fn as_str(&self) -> &str;
}

/// Splits at the first `?`. The query excludes the `?`; `/a?` gives `Some(b"")`.
pub fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>);

#[non_exhaustive]
pub enum PathRejection {
    TooLong, Empty, NotOriginForm, InvalidPercentEncoding, InvalidUtf8,
    ControlCharacter, InvalidCharacter, EncodedSlash, Backslash,
    DoubleEncoding, PathParameter, EmptySegment, DotSegment,
    EncodedDelimiter, SegmentWhitespace, LookalikeCharacter,
}
```

`parse` is the only way to create a `CanonicalPath`. `PathRejection` implements `Error`, carries no input bytes, and can be logged. An already canonical path is borrowed, not copied. `Debug` of a `CanonicalPath` prints only its length, because paths can hold secrets such as reset tokens. There is no `Display`.

## Rules

`TooLong`, `Empty` and `NotOriginForm` are checked first, in that order. Then one pass runs from left to right and the first fault decides the reason. A segment is checked for `EmptySegment`, `DotSegment` and `SegmentWhitespace` when it ends, on its decoded form.

Encoded bytes `%80` to `%FF` are read one UTF-8 character at a time, and the first bad character decides. A character cut short is `InvalidUtf8`, whatever follows it. So `/%C2%80%80` and `/%C2%85%FF` give `ControlCharacter`, while `/%FF%C2%85` and `/%C3%zz` give `InvalidUtf8`.

| # | Case | Example input | Result |
|---|---|---|---|
| 1 | Longer than 8192 bytes | `/` and 8192 × `a` | `TooLong` |
| 2 | Empty path | (empty) | `Empty` |
| 3 | No leading slash | `admin` | `NotOriginForm` |
| 4 | Asterisk (`OPTIONS *`) | `*` | `NotOriginForm` |
| 5 | Absolute or authority form | `http://h/a`, `h:443` | `NotOriginForm` |
| 6 | Root and plain paths | `/`, `/v1/orders` | unchanged |
| 7 | Trailing slash is significant | `/v1/orders/` | unchanged, differs from `/v1/orders` |
| 8 | Case is significant | `/Admin` | unchanged, differs from `/admin` |
| 9 | Broken percent sequence | `/a%`, `/a%2`, `/a%zz` | `InvalidPercentEncoding` |
| 10 | Control character, raw or encoded: U+0000 to U+001F, U+007F, encoded U+0080 to U+009F | NUL, `/a%00`, `/a%0d%0a`, `/a%7F`, `/%C2%85` | `ControlCharacter` |
| 11 | Encoded slash | `/a%2Fb`, `/..%2fadmin` | `EncodedSlash` |
| 12 | Backslash, raw or encoded | `/a\b`, `/a%5cb` | `Backslash` |
| 13 | Encoded percent sign, so no double encoding | `/a%252Fb`, `/a%25%32%46b`, `/100%25` | `DoubleEncoding` |
| 14 | Semicolon, raw or encoded | `/a;v=1`, `/..;/a`, `/a%3Bb` | `PathParameter` |
| 15 | Encoded letter, digit, `-` `.` `_` `~` | `/%61dmin`, `/v1%2e0`, `/%7Euser` | decoded: `/admin`, `/v1.0`, `/~user` |
| 16 | Encoded `!` `$` `&` `'` `(` `)` `*` `+` `,` `=` `:` `@` | `/u/a%40b.com`, `/x%3Acancel` | decoded: `/u/a@b.com`, `/x:cancel` |
| 17 | Other encoded ASCII: space `"` `<` `>` `[` `]` `^` `` ` `` `{` `\|` `}` | `/a%20b`, `/a%5b1%5d` | stays encoded, uppercase hex: `/a%20b`, `/a%5B1%5D` |
| 18 | The characters of rule 17, `#` and `?`, sent raw | `/a b`, `/a[1]`, `/a#b`, `/a?b` | `InvalidCharacter` |
| 19 | Encoded valid UTF-8 | `/%c3%a9` | stays encoded, uppercase hex: `/%C3%A9` |
| 20 | Encoded invalid UTF-8, including overlong forms | `/%FF`, `/%C0%AF`, `/%ED%A0%80`, `/%C3/%A9` | `InvalidUtf8` |
| 21 | Raw byte 0x80 to 0xFF | `/é` | `InvalidCharacter` |
| 22 | Empty segment | `//a`, `/a//b`, `/a//` | `EmptySegment` |
| 23 | Dot segment, raw or encoded | `/a/../b`, `/a/./b`, `/a/..`, `/%2e%2E/a`, `/.%2e` | `DotSegment` |
| 24 | Dots that are not a dot segment | `/...`, `/.well-known/x` | unchanged |
| 25 | Encoded `?` or `#` | `/admin%3Fx`, `/a%3f`, `/admin%23x` | `EncodedDelimiter` |
| 26 | Segment that starts or ends with whitespace: Unicode `White_Space` or U+FEFF | `/admin%20`, `/%20admin`, `/%20/a`, `/..%20/a`, `/a%C2%A0`, `/%EF%BB%BFa` | `SegmentWhitespace` |
| 27 | Look-alike of a structural character, see below | `/a/%EF%BC%8E%EF%BC%8E/b`, `/a/%E2%80%A5/b`, `/a%EF%BC%8Fadmin`, `/a%E2%81%84b` | `LookalikeCharacter` |

Rule 16 goes further than RFC 3986, which treats these characters as different when encoded. Most applications decode them, so a rule for `/x:cancel` would otherwise be bypassed with `/x%3Acancel`.

Rules 25 and 26 cover upstreams that decode a path and parse it again, or trim names. Whitespace inside a segment stays allowed, because file names use it.

Rule 27 rejects exactly these 55 characters:

- Those whose NFKC form contains `.` `/` `\` `%` `;` `?` or `#` (computed with Unicode 15.1): U+037E, U+2024 to U+2026, U+2047 to U+2049, U+2100, U+2101, U+2105, U+2106, U+2488 to U+249B, U+33C2, U+33C7, U+33D8, U+FE14, U+FE16, U+FE19, U+FE30, U+FE52, U+FE54, U+FE56, U+FE5F, U+FE68, U+FE6A, U+FF03, U+FF05, U+FF0E, U+FF0F, U+FF1B, U+FF1F, U+FF3C, U+1F100.
- Three slash forms that glibc `iconv` turns into `/` or `\`: U+2044, U+2215, U+2216.

## Guarantees

For every accepted input:

1. Normalising the result again returns the same result.
2. The result is ASCII, starts with `/`, and is not longer than the input.
3. The result and the input percent-decode to the same bytes, and two inputs that decode to the same bytes give the same result.
4. The decoded result has no dot segment, no empty segment except after a trailing slash, no `\`, `;`, `%`, `?`, `#` or control character, no slash that was encoded, no segment with whitespace at its edges, and no character of rule 27.

## What the caller does (IGW-006)

- Read the target with Pingora's `raw_path()`, never `uri.path()`, which turns `http://h/admin` into `/admin` and hides the absolute form. Call `split_target`, then `parse`. Answer any rejection with 400 and contact no upstream.
- The upstream receives the canonical path, then `?` and the query if there was one, as `split_target` returned it. The query is unchecked here. IGW-006 limits the total size, and matching on query parameters needs its own contract.
- Path rewrites run on the canonical path, and their output is parsed again. A rejected output gives 500 and contacts no upstream.

Pingora 0.9.1 changes some HTTP/1 targets before our code runs (tested). The router and the upstream still agree, but tests with real sockets see this instead of the table:

| Sent | `raw_path()` returns | Result |
|---|---|---|
| `/admin#x`, `/a?q#f`, `#x` | `/admin`, `/a?q`, `/` | accepted without the fragment |
| `/a b`, `/a"b c` | `/a%20b`, `/a%22b%20c` | accepted |
| Raw `é`, then a space and `b` | `/%C3%A9%20b` | accepted. Without the space, `é` stays raw and is rejected |
| Raw control byte | `%01` and so on | `ControlCharacter` |
| `?x` | `?x` | `Empty` |

Pingora's parse errors contain the target with its query and, for a malformed header, up to 2048 bytes of the request **including `Authorization`** (tested). Its `request_summary()` contains the query. None of these may be logged (IGW-006, IGW-008).

### Headers that replace the path or method

Some frameworks take the path or method from a header, which bypasses a decision made on the request line. Names are compared without case and with `_` equal to `-`, because CGI-style upstreams treat them alike.

- **Removed at ingress:** `Forwarded`, `X-Forwarded-*`, `X-Original-*`, `X-Rewrite-*`, `X-Envoy-Original-Path`, `X-Replaced-Path`. The gateway then sets its own forwarding headers.
- **Rejected with 400:** `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`. Removing them would run a different method than the client asked for.

Configuration can add names, not remove them.

## Matching routes and policies (IGW-005, policy phase)

Route paths in configuration must already be canonical, otherwise validation fails and shows the canonical form.

- An exact route `/admin` matches only `/admin`.
- A prefix route `/admin` matches `/admin` and everything below `/admin/`, never `/administrator` or `/admin.json`. Apart from `/`, a prefix must not end in `/`.
- The longest matching path wins; at equal length, exact wins over prefix.

**Near match.** Some upstreams ignore case, a trailing slash or a suffix, and would serve `/admin` for `/Admin`, `/admin/` or `/admin.json`. A request nearly matches route path `P` if, ignoring ASCII case, it starts with `P` and the next character is the end, `/` or `.`. For an exact route, no further segment may follow. If a request nearly matches a route that would win over the selected one, the answer is 404. An operator who wants `/admin.json` served adds a route for it. Two routes of the same kind and host whose paths differ only in case or a trailing slash are a configuration error.

A policy condition on the path that **denies** uses the near match. One that **allows** uses the exact or prefix match.

## Legitimate traffic this breaks

| Rejected | Who sends it | Likelihood |
|---|---|---|
| `%2F` | IDs that contain slashes, for example the [GitLab API](https://github.com/gitlabhq/gitlabhq/blob/master/doc/api/rest/_index.md) (`/projects/group%2Fproject`) | High for such APIs |
| `//` | Clients that join a base URL ending in `/` with a path | High |
| Raw non-ASCII, `[`, `]`, `\|` | Clients that do not encode paths | Medium |
| `;` | Matrix parameters, for example in JAX-RS | Low |
| `%3F`, `%23` | Names or titles used as IDs, such as `C%23` | Medium |
| Whitespace at the edge of a segment | Untrimmed names | Low |
| Characters of rule 27, such as `…` and full-width `？` | Titles in paths, mostly Chinese and Japanese | Low for APIs, medium for content sites |
| 404 for near matches | An upstream that serves `/orders.json` or `/v1.1` through a wider route while `/orders` or `/v1` has its own | Medium, fixed by adding a route |
| Method override headers | Clients that tunnel `PUT` or `DELETE` through `POST` | Low |
| `%25` | Names that contain a percent sign | Low |
| Absolute form | Clients configured to use the gateway as a forward proxy. RFC 9112 requires servers to accept this form, so this is a deliberate deviation | Low |
| `OPTIONS *` | Some monitoring tools | Low |

Rule 16 can also change behaviour without a rejection: `/%2B62` reaches the upstream as `/+62`. An upstream that wrongly reads `+` in a path as a space will see a different value. Upstreams that check a signature over the original path can also fail.

There is no per-route exception in this version. If an API needs `%2F`, design an explicit route option then: the policy engine must see it too.

## Not covered

These paths are accepted, and policy sees them as different from the plain path:

- Whitespace inside a segment. An upstream that puts the decoded `/admin%20x` into a new request line could serve `/admin`.
- Unicode equivalence beyond rule 27: `é` as one or two code points, full-width letters (`/%EF%BD%81dmin`), case outside ASCII, invisible characters, and conversions to a legacy character set, for example `·` to `.`.
- Windows file name rules, such as trailing dots.
- Method override through a `_method` form or query field, which Rack reads from the body.

## How this was checked

The rules, guarantees and near match were run in a throwaway model, not product code (2.2 million accepted paths). Pingora behaviour was run against 0.9.1. Header behaviour was read in the source of Symfony 3.4.0 (`X_ORIGINAL_URL`), Werkzeug (`X-Forwarded-Prefix`) and Rack (`X-HTTP-Method-Override`, `_method`); the other header names are from memory. The RFC site was unreachable, so RFC statements were not re-read.
