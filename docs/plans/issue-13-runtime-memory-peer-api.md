# Issue #13 Runtime Memory Peer API Integration Test

## Goal and scope

Add a PostgreSQL-backed API integration test proving that two explicit Runtime collection snapshots survive collection, Evidence persistence, and `GET /api/v1/investigations/{id}/diagnosis` with peer memory trend categories scoped to their original Evidence IDs and time windows.

The fixture models two mapped Compose containers on one host and service. The target grows in both windows; its peer has a flat series in the first and a rising series in the second. The expected API response retains two distinct peer snapshots, the corresponding memory Evidence IDs/windows, and the peer's different classifications. It also verifies raw cgroup paths do not escape into the response.

## Implementation

- `internal/api/diagnosis_integration_test.go`: collect two controlled Runtime snapshots using the production Runtime collector, persist each through `PersistRuntimeEvidence`, then read the public diagnosis endpoint and assert candidate identity, support Evidence IDs, per-window peer trend results, and raw identity non-disclosure.
- The test uses the existing isolated-schema helper and runs only when `RELYTHRA_TEST_DATABASE_URL` is configured; Backend CI supplies the PostgreSQL service. No production behavior or schema changes.

## Validation

- Run the focused test and confirm the local skip reason if no PostgreSQL test URL is configured.
- Run `make check`, the race-enabled API tests where practical, `git diff --check`, and gitleaks.
- Confirm CI reports execution (not skip) for the isolated PostgreSQL integration test.

## Risk and rollback

Risk is `standard`: test-only change using an isolated schema, deterministic metric/log fakes, and existing cleanup. No production behavior, API, migration, dependency, credentials, or shared database state changes. Revert the test and this plan if it proves brittle or redundant.
