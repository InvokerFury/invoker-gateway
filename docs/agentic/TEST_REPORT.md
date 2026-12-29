# Test report

Newest first. Each entry: task ID, commit SHA, environment, commands, counts, result per acceptance criterion, defects.

## 2026-12-29: IGW-011, parser part

- **Commit:** `f903efe325c62fe5a4f25e0a2a25bc610fe434f8` plus the updated `crates/gateway-core/tests/path_contract.rs`, not yet committed
- **Result:** FAIL. One criterion fails (U+00BF), and one waits for the owner. The parser does what the contract says; the gap is in the contract's list.
- **Environment:** Linux 6.18 x86_64, 4 cores, rustc 1.100.1 (nightly-2026-12-20 for fuzzing only), glibc 2.39 `iconv` and `localedef`, Python with Unicode 15.1.
- **Out of scope:** the matching and header criteria, which security checks.

Commands:

```sh
# clean clone at the commit, without and with the updated test file
cargo build --workspace --locked
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked                      # with the file: also twice in the worktree and once with --release
cargo audit                                          # root, fuzz and tests/security lock files
# converters: needs iconv, localedef with /usr/share/i18n/locales, python3; takes 2 seconds
cargo test --release --locked -p gateway-core --test path_contract -- --ignored
# from crates/gateway-core
cargo +nightly-2026-12-20 fuzz run parse_path -- -dict=fuzz/parse_path.dict -max_len=9000 -max_total_time=60
```

Counts with the updated file: 13 unit tests and 13 QA tests passed, 0 failed, the same in all runs. 3 QA converter tests are ignored by default; run on request, 2 pass and 1 fails (defect 1). The commit alone fails `cargo test`: 5 of the 12 QA tests in it still follow the old contract. The other three gates pass without the updated file.

| Parser criterion | Result |
|---|---|
| Every non-ASCII character inside, first and last; exactly the 103 characters of rule 27 give `LookalikeCharacter` inside a segment | PASS, also alone and next to dots. The list is read from the contract text |
| `iconv` in `C.UTF-8` and NFKC give no `/` `\` `%` `;` `#` | PASS for all 1,111,801 accepted characters |
| `?` only where glibc has no conversion | **FAIL**, U+00BF, see defect 1 |
| All segments of up to 5 parts, one part per kind of converter output; none becomes `.` or `..` | PASS, 18 parts, about 2 million segments, 383,863 accepted, converted with real `iconv`, with NFKC and by deletion. A test checks that the parts cover every kind of output |
| Every new example row is a unit test | PASS, 10 rows of rules 27 and 28 |
| Owner has decided on the `?` | NOT VERIFIED, no decision is recorded in the repository |

Also checked:

- The new order: rule 28 comes before rule 26.
- Fuzzing: 881,385 runs without a crash, 42 dictionary entries. With rule 28 switched off it crashes within the 60 seconds.
- A script outside the repository built all 352 locales. 345 of them transliterate, and no accepted character gives `/` `\` `%` `;` `#` in any of them. The other 7 (POSIX and Turkish-type locales) stop at a character they cannot convert; with `iconv -c` they give no structural character either. 971 characters are deleted in at least one locale, and U+00B7 is the only accepted character that becomes just a dot, both as the contract says.
- Tests can fail: 12 deliberate faults, one at a time. The QA tests caught all 12, the unit tests 11. They missed a rule 28 that ignores segments with three or more dots. The two passing converter tests also go red when their rule is broken.

Defects:

1. **U+00BF `¿` is accepted, but glibc has an explicit conversion of it to `?`** (low). It is in `translit_neutral`, which the `C` locale includes. Rule 27 claims to list every character whose glibc output contains `?`, so this one is missing. Effect: `/admin%C2%BF` becomes `/admin?`, the same risk as the 1.1 million characters without a conversion, which the contract lists as not covered.
   - Reproduce: `printf '/admin\u00bf' | LC_ALL=C.UTF-8 iconv -f UTF-8 -t ASCII//TRANSLIT` prints `/admin?`. The ignored test `question_mark_only_without_a_conversion` shows it is a conversion: it compiles the locale with `~` for missing characters, and U+00BF still gives `?`.
   - Fix: add U+00BF to rule 27 in the contract, the parser, the unit test and the fuzz target, and change 103 to 104 in the criterion. In a scratch clone, that parser change alone turns the test green. Then remove its "IGW-011" ignore reason.

Notes:

1. **Three entries of rule 27 have no visible reason.** U+0374, U+0375 and U+0387 gave no structural character in any of the 352 locales or in NFKC. They are rejected as the contract says, but U+0387 is Greek punctuation. The architect should confirm or remove them.
2. **`tests/security` is behind the contract.** 3 of its tests against the parser fail because its oracle lacks rules 27 (new part) and 28. The SEC-008 test also still fails. Both belong to security.

## 2026-12-28: IGW-002 and IGW-004

- **Commit:** `a2599df4eee7f95cd968df79cae665f412cf7672` plus the updated `crates/gateway-core/tests/path_contract.rs`, not yet committed. Replaces the entry for `e1fd621`, which passed against the 24-rule contract.
- **Result:** IGW-002 PASS, IGW-004 PASS, both on condition that the updated test file is committed. No product defects.
- **Environment:** Linux 6.18 x86_64, 4 cores, rustc 1.100.1 (nightly-2026-12-20 for fuzzing only), cargo-fuzz and cargo-audit from outside the repository. Clean clones shared the machine's cargo cache.

**The commit alone is red.** It contains the QA test file for the old contract: clippy exits 101 with 3 errors, and `cargo test` exits 101 with 6 of the 11 QA tests failing. Both exit 0 in the same clone with the updated file. To reproduce, run the clippy and test commands below in a clean clone of the commit.

Commands:

```sh
# clean clone at the commit, without and with the updated test file
cargo build --workspace --locked
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo metadata --no-deps --format-version 1 --locked
cargo tree -p gateway-core -e normal --locked
cargo audit                                          # root, fuzz and tests/security lock files
cargo test --release --locked --manifest-path tests/security/Cargo.toml -- --include-ignored
# worktree with the updated test file
cargo test --workspace --locked                      # 3 times, then once with --release
# from crates/gateway-core
cargo +nightly-2026-12-20 fuzz run parse_path -- -dict=fuzz/parse_path.dict -max_len=9000 -max_total_time=60
```

Counts: 13 unit tests and 12 QA tests, 25 passed, 0 failed, 0 ignored, the same in all four runs.

| IGW-002 criterion | Result |
|---|---|
| Four commands exit 0 in a clean clone | PASS with the updated test file, FAIL without it (see above) |
| rustc 1.100.1, only `gateway-core`, edition 2024 | PASS |
| `unsafe`, `.unwrap()`, `.expect()`, `x[0]`, `panic!()` each fail clippy | PASS, each by its own lint; a harmless function added the same way passes |
| `cargo tree` shows only `gateway-core` | PASS |
| `todo!`, `unimplemented!`, `unreachable!`, string slicing, `split_at`, `allow` without a reason | PASS, each by its own lint; `split_at` tried on slices and strings |
| `unsafe_code` is `forbid` | PASS, `#[allow(unsafe_code, reason = "...")]` gives E0453 |
| Release builds keep overflow checks | PASS, `255u8 + n` panics in a release build and wraps to 0 with the setting off |

| IGW-004 criterion | Result |
|---|---|
| Every example of the 27 rules is a unit test | PASS, matched by script against `documented_examples` (rules 1 and 21 by eye), and repeated in `rule_table` |
| Length and order boundaries | PASS |
| Property tests cover the 4 guarantees, mixed generator, paired inputs | PASS, and the results match an independent oracle: all sequences of up to 4 out of 22 fragments, all byte pairs, 20,000 random paths, and every encoded non-ASCII character inside and at the edges of a segment |
| No panic from 0 to 64 KiB | PASS, every length with two buffers |
| Canonical input is borrowed | PASS, up to 8192 bytes |
| `split_target` | PASS |
| Rejection text has no input bytes | PASS, constant per reason for all 16 reasons |
| Fuzz target asserts the guarantees, 60 seconds without a crash | PASS, 1,126,012 runs |
| `Debug` of `CanonicalPath` shows only the length | PASS; there is also no `Display` |
| The documented fuzz command uses a committed dictionary | PASS, 35 entries loaded |

The first 52 characters of rule 27 match a separate computation of NFKC forms with Unicode 15.1.

Tests can fail: 19 deliberate faults in a scratch clone, one at a time. The QA tests caught all 19 (one, an added `Display`, by refusing to compile), and every QA test went red at least once. The unit tests caught 17. They missed a panic at exactly 40,000 bytes and the added `Display`. The documented fuzz command found all 3 faults tried on it, including the encoded-dot fault it missed at `e1fd621`.

Notes, not product defects:

1. **`tests/security` is out of date.** Its 3 tests that are not ignored all fail, because its oracle still accepts `%3F` and whitespace at the edge of a segment. Of the 3 ignored ones, SEC-004 and SEC-006 now pass, and SEC-001 fails only on `/admin%20x`, which the contract accepts and lists under "Not covered". IGW-003 will run this crate in CI, so it needs updating first.
2. **`split_at_mut` is not covered by the lints.** It panics out of range like `split_at`, and passes clippy. The criterion names only `split_at`.

Upstream failures, timeouts, cancellation and restart do not apply: the code is a pure function without I/O or shared state.
