# Task Backlog

## Next (Phase 2 AC7)
- [ ] `policy/testing.py` YAML test-case runner + tests
- [ ] `policy/diff.py` rule diff + decision diff + tests
- [ ] `policy/mutation.py` mutation testing + tests
- [ ] `policies/examples/` (>=2) with passing case files; `policies/schemas/policy.schema.json`
- [ ] Mark Phase 2 DONE

## Phase 3+ (see IMPLEMENTATION_PLAN.md)
- [ ] Gateway stdio (JSON-RPC layer, both protocol eras per ADR-002)

## Deferred / ideas
- [ ] `inspection/`: sensitive-operation detection + prompt-injection risk signals (heuristic,
      never overriding deterministic rules)
- [ ] Streamable HTTP transport (post-stdio)
- [ ] Optional signed checkpoints for evidence

## Docs debt
- [ ] CONTRIBUTING.md, SECURITY.md, CODE_OF_CONDUCT.md, CHANGELOG.md (Phase 10)
- [ ] Verify npm works in sandbox before Phase 9

## Done
- [x] Phase 0, Phase 1, Phase 2 (schema, loader, paths, engine, testing, diff, mutation, examples, JSON schema)
- [x] Phase 3 (stdio JSON-RPC gateway, framing, upstream process manager, protocol & security tests)
- [x] Phase 4 (CLI: `init`, `check`, `inspect`, `serve`, `policy validate|test|diff`, README, integration tests)
- [x] Phase 5 (Evidence: SQLite store, redaction, hash-chain verify, `trace list|show|verify`, `report export`, docs)
- [x] Phase 6 (Identity & Approvals: `fingerprint_tool`, `IdentityStore`, atomic `ApprovalStore`, gateway & CLI integration)
- [x] Phase 7 (Attack Lab: 14 attack categories + control, `run_benchmark`, `run_attack_mutations`, JSON/MD reports, CLI `attack`)
- [x] Phase 8 (Replay: `PolicySnapshotStore`, read-only `replay_event`, decision diffs, JSON/MD reports, CLI `replay`, `docs/replay.md`)
- [x] Phase 9 (API & Dashboard: FastAPI `/api/v1`, `TokenManager`, `sentinel api`, React+TS+Vite `frontend/`, `docs/{api,dashboard}.md`)
- [x] Phase 10 (Skills & Docs: 4 `SKILL.md` skills, `docs/{installation,architecture,security,troubleshooting}.md`, governance files, `README.md`)
- [x] Phase 11 (Hardening: `scripts/demo.py`, `docs/{security-audit,release-readiness,benchmark-results,compatibility,release-checklist}.md`)
