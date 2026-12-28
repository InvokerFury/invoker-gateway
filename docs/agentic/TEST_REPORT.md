# Test report

Newest first. Each entry: task ID, commit SHA, environment, commands, counts, result per acceptance criterion, defects.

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
