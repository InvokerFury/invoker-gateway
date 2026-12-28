# Invoker Gateway

`MASTER_PROMPT.md` is the product spec. `AGENTIC_ENGINEERING.md` is the process charter. This file says how the charter runs in Claude Code. Current state: `docs/agentic/SPRINT.md`.

Write repository files in English. Report to the owner in Indonesian.

## Who does what

The main session is the orchestrator: it runs the loop, starts agents, integrates branches, commits, and is the only writer of `BACKLOG.md`, `SPRINT.md`, `ROADMAP.md` and `AGENT_STATUS.md`. The architect holds the design gates (steps 1 and 7 of the charter).

| Agent | Writes | Gate it holds |
|---|---|---|
| `architect` | `docs/architecture/`, `DECISIONS.md` | Design before code, consistency after |
| `rust-backend` | `crates/`, `migrations/`, `tests/`, Cargo files | none, it never approves its own work |
| `qa` | `tests/`, `crates/*/tests/`, `TEST_REPORT.md` | Acceptance criteria |
| `security` | `docs/security/`, `tests/security/`, `SECURITY_FINDINGS.md` | Security verdict |

Frontend, performance, devops and reviewer are not active. `ROADMAP.md` lists what must be true before each is added. Until the reviewer exists, run `/code-review` on the complete diff in its place, and record hot-path impact as "not measured" rather than guessing.

## Running a task

1. Pick a `TODO` task whose dependencies are `DONE`. Set `IN_PROGRESS`.
2. `architect` confirms the design and makes each acceptance criterion testable.
3. `rust-backend` implements in its own worktree and returns branch, worktree path and commit SHA.
4. `qa` and `security` each get the task ID, worktree path and SHA. Do not pass them the implementer's summary or claims: they judge the code. They may run in parallel.
5. `/code-review` on the full diff, then `architect` checks consistency.
6. Set `REVIEW` and show the owner the result. Set `DONE` only with evidence filled in and `Verified by` naming an agent other than the assignee.

If a gate fails, send the finding back to step 3. After 3 failed rounds on one task set `BLOCKED`, write down the root cause and ask the owner.

Run agents in parallel only when their write paths do not overlap. `Cargo.toml`, `Cargo.lock` and `migrations/` have one writer at a time.

## Gates before review

    cargo fmt --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo audit
    python3 .claude/hooks/check_tasks.py

Paste real output as evidence. If a check cannot run, say so. Never add an ignore or allow entry to turn a gate green without the owner's approval.

## Owner approval

Section 10 of the charter lists what needs approval. `.claude/hooks/guard.py` stops the commands it can recognise, but it matches text and can be bypassed, so a command getting through does not mean it was approved. Agents do not edit `.claude/`.

## Rules learned in Phase 0

- Pingora does not normalise paths, strip client identity headers, or require `Host`. The gateway must. See `docs/architecture/phase-0-assessment.md`.
- Router, policy engine and upstream must all see the same normalised path.
