# Test report

Newest first. Each entry: task ID, commit SHA, environment, commands, counts, result per acceptance criterion, defects.

## 2026-12-28: IGW-002 and IGW-004

- **Commit:** `e1fd621373d410ef40cf60a4e841a6ca1c12a927`
- **Result:** IGW-002 PASS, IGW-004 PASS. No product defects.
- **Environment:** Linux 6.18 x86_64, 4 cores, rustc 1.100.1 (nightly-2026-12-20 for fuzzing only), cargo-fuzz and cargo-audit from outside the repository. The clean clone had its own target directory but shared the machine's cargo cache.

Commands:

```sh
# clean clone at the commit
cargo build --workspace --locked
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo metadata --no-deps --format-version 1 --locked
cargo tree -p gateway-core -e normal --locked
cargo audit                                          # root and fuzz lock files
# worktree with the QA tests added
cargo test --workspace --locked                      # 3 times, then once with --release
# from crates/gateway-core
cargo +nightly-2026-12-20 fuzz run parse_path -- -max_len=9000 -max_total_time=60
```

Counts: 11 existing tests and 11 new QA tests in `crates/gateway-core/tests/path_contract.rs`, 22 passed, 0 failed, 0 ignored, the same in all four runs.

| IGW-002 criterion | Result |
|---|---|
| Four commands exit 0 in a clean clone | PASS |
| rustc 1.100.1, only `gateway-core`, edition 2024 | PASS |
| `unsafe`, `.unwrap()`, `.expect()`, `x[0]`, `panic!()` each fail clippy | PASS, each by its own lint; a harmless function added the same way passes |
| `cargo tree` shows only `gateway-core` | PASS |

| IGW-004 criterion | Result |
|---|---|
| Every example of the 24 rules is a unit test | PASS, compared by hand with `documented_examples` and repeated in `rule_table` |
| Length and order boundaries | PASS |
| Property tests cover the 4 guarantees, mixed generator, paired inputs | PASS, and the results match an independent oracle: all sequences of up to 4 out of 20 fragments, all byte pairs, every encoded Unicode scalar, 20,000 random paths |
| No panic from 0 to 64 KiB | PASS, every length with two buffers |
| Canonical input is borrowed | PASS, up to 8192 bytes |
| `split_target` | PASS |
| Rejection text has no input bytes | PASS, constant per reason for all 13 reasons |
| Fuzz target asserts the guarantees, 60 seconds without a crash | PASS, 973,232 runs; two more runs with seeds and a dictionary, 1.1 and 1.2 million, also without a crash |

Tests can fail: 14 deliberate faults in a scratch clone each turned at least one QA test red, and every QA test went red at least once. The existing tests caught 13. They missed a panic at exactly 40,000 bytes.

Notes, not defects:

1. **The documented fuzz command searches weakly.** With encoded dots no longer recognised as dot segments (`segment.push(decoded)` replaced by `Segment::Other`), it ran 60 seconds without finding the fault. The assertions do work: the input `/%2e` crashes that build, and a dictionary or `-max_len=64` found it within 60 seconds. Suggestion: commit a small dictionary or seed corpus.
2. **The contract does not say which reason wins inside one encoded run.** `/%C2%80%80` is a control character followed by a stray byte. The code returns `ControlCharacter`. The QA oracle first expected `InvalidUtf8` and was changed to match "the first fault decides". Both reject the path. Suggestion: add one sentence to the contract.

Upstream failures, timeouts, cancellation and restart do not apply: the code is a pure function without I/O or shared state.
