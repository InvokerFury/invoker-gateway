# Path normalisation contract

Task IGW-004, spec sections 3.2 and 6.1. Date: 2026-12-28.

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
}
```

`parse` is the only way to create a `CanonicalPath`. `PathRejection` implements `Error`, carries no input bytes, and can be logged. An already canonical path is borrowed, not copied.

## Rules

`TooLong`, `Empty` and `NotOriginForm` are checked first, in that order. Then one pass runs from left to right and the first fault decides the reason. A segment is checked for `EmptySegment` and `DotSegment` when it ends, on its decoded form. A run of encoded bytes `%80` to `%FF` is checked when it ends, before the next byte is read.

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
| 17 | Other encoded ASCII: space `"` `#` `<` `>` `?` `[` `]` `^` `` ` `` `{` `\|` `}` | `/a%20b`, `/a%3fb`, `/a%5b1%5d` | stays encoded, uppercase hex: `/a%20b`, `/a%3Fb`, `/a%5B1%5D` |
| 18 | The characters of rule 17 sent raw | `/a b`, `/a[1]`, `/a#b`, `/a?b` | `InvalidCharacter` |
| 19 | Encoded valid UTF-8 | `/%c3%a9` | stays encoded, uppercase hex: `/%C3%A9` |
| 20 | Encoded invalid UTF-8, including overlong forms | `/%FF`, `/%C0%AF`, `/%ED%A0%80`, `/%C3/%A9` | `InvalidUtf8` |
| 21 | Raw byte 0x80 to 0xFF | `/é` | `InvalidCharacter` |
| 22 | Empty segment | `//a`, `/a//b`, `/a//` | `EmptySegment` |
| 23 | Dot segment, raw or encoded | `/a/../b`, `/a/./b`, `/a/..`, `/%2e%2E/a`, `/.%2e` | `DotSegment` |
| 24 | Dots that are not a dot segment | `/...`, `/.well-known/x` | unchanged |

Rule 16 goes further than RFC 3986, which treats these characters as different when encoded. Most applications decode them, so a rule for `/x:cancel` would otherwise be bypassed with `/x%3Acancel`.

## Guarantees

For every accepted input:

1. Normalising the result again returns the same result.
2. The result is ASCII, starts with `/`, and is not longer than the input.
3. The result and the input percent-decode to the same bytes, and two inputs that decode to the same bytes give the same result.
4. The decoded result has no dot segment, empty segment, `\`, `;`, `%` or control character, and no slash that was encoded.

## What the caller does (IGW-006)

- Read the target with Pingora's `raw_path()`, call `split_target`, then `parse`. Answer any rejection with 400 and contact no upstream.
- The upstream receives the canonical path, then `?` and the query if there was one. The query bytes are unchanged and unchecked here. IGW-006 limits the total size, and matching on query parameters needs its own contract.
- Path rewrites run on the canonical path, and their output is parsed again.
- Pingora 0.9.1 drops a `#fragment` in `set_raw_path` before our code runs, so `/admin#x` arrives as `/admin`. The router and the upstream still agree.

Route paths in configuration (IGW-005) must already be canonical, otherwise validation fails and shows the canonical form.

## Legitimate traffic this breaks

| Rejected | Who sends it | Likelihood |
|---|---|---|
| `%2F` | IDs that contain slashes, for example the [GitLab API](https://github.com/gitlabhq/gitlabhq/blob/master/doc/api/rest/_index.md) (`/projects/group%2Fproject`) | High for such APIs |
| `//` | Clients that join a base URL ending in `/` with a path | High |
| Raw non-ASCII, `[`, `]`, `\|` | Clients that do not encode paths | Medium |
| `;` | Matrix parameters, for example in JAX-RS | Low |
| `%25` | Names that contain a percent sign | Low |
| Absolute form | Clients configured to use the gateway as a forward proxy. RFC 9112 requires servers to accept this form, so this is a deliberate deviation | Low |
| `OPTIONS *` | Some monitoring tools | Low |

Rule 16 can also change behaviour without a rejection: `/%2B62` reaches the upstream as `/+62`. An upstream that wrongly reads `+` in a path as a space will see a different value. Upstreams that check a signature over the original path can also fail.

There is no per-route exception in this version. If an API needs `%2F`, design an explicit route option then: the policy engine must see it too.

## Not covered

- An upstream that ignores case or trailing slashes sees `/Admin` and `/admin/` as `/admin`. A deny rule for `/admin` inside a wider allowed prefix would miss them. IGW-005 and the policy phase must handle this.
- Unicode normalisation: `é` as one or two code points stays two different paths.
- Windows file name rules, such as trailing dots.

The rules and guarantees were checked with a throwaway model, not with product code. RFC statements were not re-read for this document because the RFC site was unreachable.
