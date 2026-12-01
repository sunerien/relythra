# Issue #13 Runtime Memory Peer Contrast Plan

## Goal and scope

Add one bounded diagnosis slice for explicit Docker Compose Runtime mappings: detect a strictly increasing memory series for an explicitly mapped container and compare its declared same-host/service/mapping-version peers over the same Evidence window. Return a low-confidence per-container memory-growth signal and a structured comparison containing only observed trend classifications, each scoped to its source Evidence ID and observation window.

This does not claim a peer is healthy, infer a leak or restart cause, identify raw cgroups as services, add lifecycle facts, or complete Issue #13. Unmapped, stale, partial, clock-skewed, wrong-scope, and unsupported-template observations cannot support the candidate. Evidence source independence remains one Prometheus group.

## Implementation

- `internal/diagnosis/rules.go`: accept the existing Runtime container-memory template in the diagnosis registry; validate Docker Compose scope and explicit mapping; use ordered finite nonnegative samples; emit per-container low-confidence candidates with bounded peer trend categories and explicit uncertainty requirements; bump the ruleset version.
- `internal/diagnosis/rules_test.go`: prove the initial failure, mapped-only instance-level signal, peer trend contrast, and exclusion of raw/unmapped and stale observations.
- `web/src/test/investigationFixture.ts`: update the fixture's ruleset version.

## Validation

- TDD: `go test ./internal/diagnosis -run 'TestAnalyzeRuntimeMemoryGrowth' -count=1` must fail before implementation and pass afterwards.
- Run `make check`, `go test -race ./internal/diagnosis -count=1`, and `git diff --check`.
- Inspect API serialization compatibility and ensure added peer comparison data is optional and bounded by the already bounded Runtime observation set.

## Risk and rollback

Risk is `high`: a new public diagnosis signal can mislead operators. The candidate remains LOW confidence, retains its source Evidence ID, explicitly says memory-leak causality and peer health are unproven, and only compares peers explicitly linked by the mapping version. No migration, dependency, source query, or external write is added. Revert the PR to remove the new interpretation.
