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
- [x] Phase 0, Phase 1, Phase 2a (schema, loader, paths, engine)
