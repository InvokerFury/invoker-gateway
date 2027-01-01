# Path normalisation contract

Tasks IGW-004 and IGW-011, spec sections 3.2 and 6.1. Revised 2026-12-29 for SEC-008, SEC-009, SEC-011, SEC-018 and SEC-019.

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
| 27 | Look-alike of a structural character, see below | `/a/%EF%BC%8E%EF%BC%8E/b`, `/a/%E2%80%A5/b`, `/a%EF%BC%8Fadmin`, `/a%E2%81%84b`, `/a%E2%A7%B8b`, `/a%C2%BC` | `LookalikeCharacter` |
| 28 | Segment with at least one dot (`.` or U+00B7) and one non-ASCII character, and no ASCII character other than dots and spaces | `/a/.%E2%80%8B./b`, `/a/.%CC%81./b`, `/a/%C2%B7%C2%B7/b`, `/.%C3%A9`, `/..%C2%A0` | `DotSegment` |
| 28 | The same characters next to other ASCII, or without a dot | `/col%C2%B7legi`, `/%E6%97%A5.pdf`, `/%E2%9D%A4%EF%B8%8F` | unchanged |

Rule 16 goes further than RFC 3986, which treats these characters as different when encoded. Most applications decode them, so a rule for `/x:cancel` would otherwise be bypassed with `/x%3Acancel`.

Rules 25 and 26 cover upstreams that decode a path and parse it again, or trim names. Whitespace inside a segment stays allowed, because file names use it.

Rules 27 and 28 cover upstreams that convert a path after their own checks, with NFKC or with glibc `iconv -t ASCII//TRANSLIT`.

**Rule 27** rejects these 104 characters, 52 ranges:

- NFKC form contains `.` `/` `\` `%` `;` `?` or `#`: U+037E, U+2024 to U+2026, U+2047 to U+2049, U+2100, U+2101, U+2105, U+2106, U+2488 to U+249B, U+33C2, U+33C7, U+33D8, U+FE14, U+FE16, U+FE19, U+FE30, U+FE52, U+FE54, U+FE56, U+FE5F, U+FE68, U+FE6A, U+FF03, U+FF05, U+FF0E, U+FF0F, U+FF1B, U+FF1F, U+FF3C, U+1F100.
- glibc converts it to text with one of these other than `.`: U+00BC to U+00BF, U+00F7, U+0374, U+0375, U+0387, U+1364, U+1367, U+2044, U+2150 to U+215F, U+2189, U+2215, U+2216, U+2571, U+2572, U+27CB, U+27CD, U+29E3, U+29E5, U+29F5, U+29F8, U+29F9, U+33A7, U+33A8, U+33AE, U+33AF, U+33C6, U+33DE, U+33DF, U+1F494, U+1F609, U+1F60F, U+1F615, U+1F61C, U+1F63C.

**Rule 28** needs no list. glibc deletes 971 characters, not only invisible ones: most are combining accents, and some locales delete the Cyrillic letter U+042A. Rejecting default-ignorable or format characters would therefore miss `.` U+0301 `.`, and it would break ZWNJ in Persian, ZWJ in Indic scripts and emoji, and U+FE0F in emoji. A deleted character can only create a dot segment when nothing but dots is left, so the rule checks that. U+00B7 counts as a dot because glibc turns it into one.

In rule 27, U+0374, U+0375 and U+0387 look harmless in most locales, but with `LC_ALL=C` glibc turns them into `#`, `` #` `` and `;`. Servers often run in that locale, so they stay on the list. The Catalan middle dot U+00B7 is a different character and stays allowed.

## Guarantees

For every accepted input:

1. Normalising the result again returns the same result.
2. The result is ASCII, starts with `/`, and is not longer than the input.
3. The result and the input percent-decode to the same bytes, and two inputs that decode to the same bytes give the same result.
4. The decoded result has no dot segment, no empty segment except after a trailing slash, no `\`, `;`, `%`, `?`, `#` or control character, no slash that was encoded, no segment with whitespace at its edges, no character of rule 27, and no segment of rule 28.
5. After NFKC, or after glibc `//TRANSLIT` to ASCII, the decoded result has no new dot segment, `/`, `\`, `%`, `;` or `#`. The same holds for `?`, except where glibc writes it for a character it cannot convert, see "Not covered".

## What the caller does (IGW-006)

- Read the target with Pingora's `raw_path()`, never `uri.path()`, which turns `http://h/admin` into `/admin` and hides the absolute form. Call `split_target`, then `parse`. Answer any rejection with 400 and contact no upstream.
- The upstream receives the canonical path, then `?` and the query if there was one, as `split_target` returned it. The query is unchecked here. IGW-016 limits the total size, and matching on query parameters needs its own contract.
- Path rewrites run on the canonical path, and their output is parsed again. A rejected output gives 500 and contacts no upstream.

Pingora 0.9.1 changes some HTTP/1 targets before our code runs (tested). The router and the upstream still agree, but tests with real sockets see this instead of the table:

| Sent | `raw_path()` returns | Result |
|---|---|---|
| `/admin#x`, `/a?q#f`, `#x` | `/admin`, `/a?q`, `/` | accepted without the fragment |
| `/a b`, `/a"b c` | `/a%20b`, `/a%22b%20c` | accepted |
| Raw `é`, then a space and `b` | `/%C3%A9%20b` | accepted. Without the space, `é` stays raw and is rejected |
| Raw control byte | `%01` and so on | `ControlCharacter` |
| `?x` | `?x` | `Empty` |

With HTTP/2 the fragment is dropped too: `/a#x` arrives as `/a` and `/a?q#f` as `/a?q` (tested).

Pingora's parse errors contain the target with its query and, for a malformed header, up to 2048 bytes of the request **including `Authorization`** (tested). Its `request_summary()` contains the query. None of these may be logged (tested in IGW-008).

### Headers that replace the path or method (IGW-013)

Some servers take the path, user, client address or method from a header, which bypasses a decision made on the request line. Names are compared without case and with `_` equal to `-`, because CGI-style servers treat them alike. The rules apply in this order:

1. **Rejected with 400:** `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`. Removing them would run a different method than the client asked for.
2. **Removed at ingress:** `Forwarded`, `X-Forwarded-*`, `X-Original-*`, `X-Rewrite-*`, `X-Envoy-Original-Path`, `X-Replaced-Path`, `Script-Name`, `Path-Info`, `Remote-User`, `X-Real-IP`, `True-Client-IP`, `Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `CF-Connecting-IP`, `CF-Connecting-IPv6`, `Fastly-Client-IP`, `X-Forwarded`, `Forwarded-For`, `Proxy`, and `X-Consumer-*`, which is reserved for the gateway's identity headers. The gateway then sets its own forwarding headers, see below. `Proxy` is on the list because CGI programs see it as `HTTP_PROXY` ([httpoxy](https://httpoxy.org/)). The list cannot be complete: operators add other headers their upstream trusts.
3. **Also removed:** every other header whose name has a character besides letters, digits and `-`. This covers `SCRIPT_NAME` at gunicorn and any unknown header of that kind. nginx drops names with `_` by default too.

Configuration can add names to 1 and 2, never remove them. It can allow a single name from 3, such as `api_key`, but not one that equals a name in 1 or 2 or a header the gateway sets itself. For this check every character other than a letter or digit counts as `-`, so `x.forwarded.for` cannot be allowed either.

**Headers the gateway sets**, such as identity and forwarding headers, are set only in `upstream_request_filter`. Pingora removes every header the client names in `Connection`, and it does so after `request_filter` but before `upstream_request_filter`. A header set earlier can therefore be removed by the client (tested). For `Host`, `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`, Pingora answers 400 instead.

## Matching routes and policies (IGW-005, policy phase)

Route paths in configuration must already be canonical, otherwise validation fails and shows the canonical form.

- An exact route `/admin` matches only `/admin`.
- A prefix route `/admin` matches `/admin` and everything below `/admin/`, never `/administrator` or `/admin.json`. Apart from `/`, a prefix must not end in `/`.
- The longest matching path wins; at equal length, exact wins over prefix.

**Near match.** Some upstreams ignore case, a trailing slash or a suffix, and would serve `/admin` for `/Admin`, `/admin/` or `/admin.json`. To compare a request with a path `P`, first remove one trailing `/` from `P`, so `/` becomes empty. The request nearly matches if, ignoring ASCII case, it starts with the rest of `P` and the next character is the end, `/` or `.`. For an exact path, no further segment may follow. Every exact or prefix match is also a near match.

| `P` | Nearly matches | Does not |
|---|---|---|
| exact `/admin` or `/admin/` | `/admin`, `/Admin`, `/admin/`, `/admin.json` | `/administrator`, `/admin/x` |
| prefix `/admin` | the same, `/Admin/x`, `/admin.json/x` | `/administrator` |
| prefix `/` | every path | |
| exact `/` | `/` | `/orders` |

**Routes.** If a request nearly matches a route that would win over the selected one, the answer is 404. An operator who wants `/admin.json` served adds a route for it. Two routes on the same host whose paths differ only in case or a trailing slash are a configuration error, also when one is exact and the other a prefix. An exact and a prefix route with the identical path are allowed.

With both exact `/orders` and prefix `/orders`, `/orders/x` selects the prefix route, but `/orders/` gives 404. This is deliberate: an upstream that ignores the slash would serve the page of the exact route under the rules of the prefix route. No extra route changes this. An operator who needs `/orders/` uses only the prefix route, which matches `/orders`, `/orders/` and everything below, and sets different rules for `/orders` with a policy.

**Policies.** A path condition uses the near match where matching reduces access, and the exact or prefix match where matching gives access:

- Near match: a deny, an extra requirement such as MFA, and a negated condition in an allow ("allow except `/admin`").
- Exact or prefix match: an allow, and an exception to a deny. With "deny everything except `/public`", `/Public`, `/public/` and `/public.json` stay denied when the exception is exact.

A deny that matches always wins over an allow. So with a deny on exact `/admin` and an allow on prefix `/`, `/Admin` is denied. Only an exception written in the deny itself can lift it.

## Legitimate traffic this breaks

| Rejected | Who sends it | Likelihood |
|---|---|---|
| `%2F` | IDs that contain slashes, for example the [GitLab API](https://github.com/gitlabhq/gitlabhq/blob/master/doc/api/rest/_index.md) (`/projects/group%2Fproject`) | High for such APIs |
| `//` | Clients that join a base URL ending in `/` with a path | High |
| Raw non-ASCII, `[`, `]`, `\|` | Clients that do not encode paths | Medium |
| `;` | Matrix parameters, for example in JAX-RS | Low |
| `%3F`, `%23` | Names or titles used as IDs, such as `C%23` | Medium |
| Whitespace at the edge of a segment | Untrimmed names | Low |
| Characters of rule 27, such as `…`, `½`, `÷`, `¿`, full-width `？`, 😉 | Titles in paths, mostly Chinese and Japanese, and Spanish questions | Low for APIs, medium for content sites |
| Segments of rule 28, such as `约翰·史密斯`, `東京.大阪` or `.é` | Foreign names in Chinese, names without any ASCII letter or digit but with a dot | Low for APIs, medium for Chinese content sites |
| Headers with `_` or other unusual characters in the name | Clients that send `api_key` or `access_token` as a header; the upstream then sees no credential | Medium, fixed by allowing the name |
| 404 for `/orders/` when `/orders` has both an exact and a prefix route | Clients that add a trailing slash, and upstreams that redirect `/orders` to `/orders/` | Medium, fixed by using only the prefix route |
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
- Whitespace that reaches the edge of a segment only after conversion. Rule 26 looks at the segment before conversion, so `/admin%20%E2%80%8B` is accepted, and glibc turns it into `/admin ` with a trailing space. An upstream must convert and then trim to serve `/admin`. The same upstream would already accept `/admin%E2%80%8B` as `/admin`, so this adds no new risk.
- Unicode equivalence beyond rules 27 and 28: `é` as one or two code points or as `e`, full-width letters (`/%EF%BD%81dmin`), case outside ASCII, and deleted characters inside a name (`/adm%E2%80%8Bin`) or as a whole segment (`/%E2%80%8B/admin`, which becomes `//admin`).
- **Characters a converter replaces with `?`.** glibc does this for about 1.1 million code points, including all Chinese and Japanese characters. An upstream that converts the path to ASCII and then parses it again reads `/admin%E6%97%A5` as `/admin` with an empty query, and `/a/..%E6%97%A5x` as `/a/..`. No list of characters fixes this. Only rejecting all non-ASCII paths would. Other converters that replace unknown characters with `?` do the same.
- **Conversion to a character set other than ASCII.** Some turn a currency sign into `\`: glibc does it for `¥` in Shift_JIS and for `₩` in JOHAB, so `/a%C2%A5b` becomes `/a\b`.
- Converters other than NFKC and glibc, such as Windows best-fit or Python `unidecode`.
- Windows file name rules, such as trailing dots.
- Method override through a `_method` form or query field, which Rack reads from the body.

## How this was checked

- **Rule 27:** computed from the output of glibc 2.39 `iconv -f UTF-8 -t ASCII//TRANSLIT` for every non-ASCII Unicode character in all 352 locales that `localedef` could build and in the built-in `C` locale, and from NFKC and NFKD with Unicode 15.1. A newer glibc or Unicode version needs a new run.
- **Rule 28:** 1.1 million segments of up to 5 parts, one part for each kind of converter output, run through a throwaway model. The accepted ones were converted with `iconv` in 7 locales, with NFKC and NFKD, and by deleting all non-ASCII characters. None became a dot segment.
- **Near match:** the same model, 26,508 pairs of rule and path.
- **Currency signs:** `iconv` from glibc 2.39.
- **Pingora:** run against 0.9.1. The `Connection` rule is in `pingora-proxy` `src/proxy_common.rs` (`ConnectionNominations`).
- **Headers:** read in the source of Symfony 3.4.0 (`X_ORIGINAL_URL`), Werkzeug (`X-Forwarded-Prefix`), Rack (`X-HTTP-Method-Override`, `_method`), gunicorn (`SCRIPT_NAME`, `PATH_INFO`, `REMOTE_USER`) and nginx (`underscores_in_headers`). The other header names are from memory.
- **Not checked:** RFC statements, because the RFC site was unreachable.
