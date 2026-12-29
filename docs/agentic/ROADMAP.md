# Roadmap

Phases and exit criteria are defined in `MASTER_PROMPT.md` section 19. Status is `DONE` only when the exit criteria are met.

| Phase | Status | Depends on |
|---|---|---|
| 0 Discovery | DONE | |
| 1 Core foundations | IN_PROGRESS | 0 |
| 2 Routing and upstreams | TODO | 1 |
| 3 Authentication | TODO | 2 |
| 4 Policy engine | TODO | 3 |
| 5 Traffic management | TODO | 4 |
| 6 WAF and security integrations | TODO | 2 |
| 7 Control plane and dashboard | TODO | 4 |
| 8 Cluster and HA | TODO | 7 |
| 9 Observability and integrations | TODO | 1; dashboards need 7 |
| 10 Backup, restore, packaging | TODO | 7 |
| 11 Hardening and performance | TODO | all |

## Agents to add later

| Agent | Add when | Its own acceptance criteria must include |
|---|---|---|
| reviewer | First product crate is merged | Reads the full diff without the implementer's summary; every finding has file, line and failure scenario; rejects untested error paths and docs that do not match behaviour |
| performance | A proxy path works (end of Phase 1) | Before and after numbers from the same machine and configuration, with security controls on |
| devops | A binary exists to package (Phase 2) | Clean install, upgrade and rollback run for real |
| frontend | Management API has a reviewed OpenAPI contract (Phase 7) | Runs against the real API, with no invented data |

Adding one means: write `.claude/agents/<name>.md`, add its paths to `OWNERS` in `guard.py`, extend `test_hooks.py`, and get the owner's approval.

**Kept for the path rewrite task (not in the configuration format yet):** a rewritten path is parsed again as `CanonicalPath`; a rejected result gives 500 and no upstream contact.

**Before Phase 7 or reload while serving, whichever is first:** limit the memory the configuration parser can use (SEC-020).
