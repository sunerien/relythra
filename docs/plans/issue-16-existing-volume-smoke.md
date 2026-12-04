# Issue #16 existing-volume smoke plan

## Goal

Keep the current three end-to-end demo executions while exercising both a clean project and a previously initialized persistent volume. The reused-volume pass must prove that a prior Investigation with completed evidence collection and its Runtime Evidence survive container shutdown/startup, then complete a new slow-SQL alert, deployment, collection, diagnosis, recovery, and resolution flow.

## Scope

- Extend `scripts/demo-smoke.sh` with an internal reuse mode that accepts only a generated `relythra-demo-smoke-*` project, uses a caller-owned temporary secret directory, preserves that project’s volumes on child exit, and—on the second pass—requires prior Runtime Evidence before continuing.
- Update `scripts/demo-repeat-smoke.sh` to run one independent clean smoke, then two complete smoke passes in the same isolated project with the same temporary credentials; remove that project and its volumes in the wrapper trap. This keeps three full E2E runs in the CI job.
- Make the demo Release and DeploymentEvent fixture identifiers safe to repeat against an existing PostgreSQL volume without reusing an event idempotency key across separate runs.
- Add an automated shell orchestration regression with fake `make` and `docker` executables. Existing-volume evidence assertion remains in the real Compose CI path.
- Update `docs/demo.md` and this plan with exact volume preservation and cleanup behavior.

## Acceptance

1. `make demo-smoke-repeat` executes three full smoke runs: one fresh project, one fresh persistent test project, and one complete rerun against that same persistent project.
2. Both persistent passes receive exactly the same seven secret files and Compose project name; the second pass sets the persisted-state verification guard.
3. In the reused-volume pass, before seeding/upserting configuration, SQL requires at least one prior Inventory Investigation with a COMPLETED collection job, a RESOLVED alert, all five source types and at least eight persisted Runtime Evidence records. Missing data fails with a precise stage.
4. Release upsert is deterministic for the same service/version/source Commit. Each DeploymentEvent uses a unique run-scoped idempotency key based on its actual start timestamp.
5. The wrapper trap always removes its generated test project, volumes, and secrets after success or failure. The standalone default `make demo-smoke` keeps its current isolated-project cleanup behavior.
6. The fake-tool orchestration test passes, `make check` passes, `gitleaks` and `git diff --check` pass, and remote Backend, Frontend, and Compose smoke checks pass on the final head.

## Implementation plan

1. Add a failing `scripts/demo_repeat_smoke_test.py` that runs the repeat wrapper with fake `make`/`docker` commands and asserts fresh/reuse/verify modes, stable project/secret identity, and final volume deletion.
2. Add validated internal reuse inputs and persistence guard to `scripts/demo-smoke.sh`; preserve volumes only when the wrapper supplies the internal reuse contract.
3. Refactor `scripts/demo-repeat-smoke.sh` to create one temporary secret set and isolated project, orchestrate the three runs, and guarantee final teardown on all exits.
4. Make Release seeding idempotent and DeploymentEvent keys distinct per pass; add focused tests for the generated external ID if needed.
5. Update docs, run targeted tests, `make check`, secrets scan and diff checks; push a PR with `Refs #16` because the parent issue retains any unmet requirements beyond the demonstrated volume scenario.

## Risk and rollback

Risk is `standard`: this changes only disposable Compose smoke orchestration and test fixtures, with no production service or schema changes. Every run uses a generated project name and temporary credentials; only that exact project is removed. Revert the PR to restore the three independent fresh-project runs.

## PR #127 CI regression repair

The reused-volume guard assumed that evidence collection transitions an Investigation to a terminal status. The Worker completes `investigation_collection_jobs`, while the current diagnosis endpoint evaluates rules on read. Run `internal/store/demo_smoke_test.go` against an isolated PostgreSQL schema with the exact SQL embedded in `scripts/demo-smoke.sh`. First reproduce rejection of a MATCHED Investigation with a COMPLETED collection job and the required Evidence. Then require the completed collection job and resolved alert while preserving the five-source and eight-Runtime checks. Cover incomplete jobs, missing sources, insufficient Runtime rows and incorrect project/service. Update the guard error and demonstration documentation, run the regression and repository checks, push to the existing PR and verify all three required CI checks. Rollback is reverting this repair commit.


### Retained Runtime history readiness

The next CI run passed the repaired persistence guard, then observed 78 cgroup memory series at the start of the reused-volume pass. The first two passes settled at 62 and 61. Retained telemetry and recreated containers can overlap during Prometheus lookback after restart. Move the unchanged cardinality guard into the existing bounded 420-second baseline readiness loop, so collection starts only when both cardinality and history are ready. Keep the 64-cgroup serializer limit and the later pre-alert recheck. Add regression cases for temporary over-capacity followed by readiness, and over-capacity that persists through the deadline and fails without writing a baseline. Only `scripts/demo-assert.py`, its existing tests and demonstration documentation change for this follow-up. Revert the follow-up commit to restore immediate capacity rejection.
