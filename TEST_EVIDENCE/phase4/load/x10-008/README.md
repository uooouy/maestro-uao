# UAO-X10-008 — flaky-test diagnosis

Base: `main` c7d7020. Local environment: Python 3.12.3, isolated venv, SQLite,
single host, no PostgreSQL server available locally (CI is the PostgreSQL gate).

## Documented failures

1. `test_worker_crash_recovery_is_bounded_by_lease_timeout` — failed in CI run
   50426375079 on the same head that later passed; failed once locally on #27;
   4/4 alone on main (third review).
2. `tests/distributed/test_limits.py:62` (`peak == 1`) — failed on PostgreSQL in
   CI run 50463686358 (push), while the pull_request run was green (fourth review).
3. `test_worker_kill9_reroute_without_duplicate_effects` — one intermittent local
   failure under CPU contention during #28 work; passed alone and on full rerun.

CI job logs were not readable through the available connector tools in this
session (no Actions-log tool); the run IDs and failing assertions above are from
the reviewer reports, not re-derived here.

## Local repetition before the fix (unloaded, then 6-way parallel stress)

| Test | Sequential | Parallel stress |
|---|---|---|
| test_limits concurrency (SQLite) | 30/30 passed | — |
| test_worker_kill9 | 15/15 passed | 3/3 passed |
| test_worker_crash_recovery | 15/15 passed | 3/3 passed |

None reproduced locally. The diagnoses below are from code analysis of the
documented failure modes; each fix removes a real race whether or not it was
the exact trigger of the recorded run.

## Root causes and fixes

### test_limits peak == 1 — product race on PostgreSQL (proven by construction)

`ControlPlane.claim` counted RUNNING tasks per tenant/capability with plain
SELECTs inside the claim transaction. On SQLite `BEGIN IMMEDIATE` serializes
claims, so the count is exact. On PostgreSQL the candidate rows are locked
(`FOR UPDATE SKIP LOCKED`) but the quota count is not: two workers claiming
different tasks concurrently can both observe `cap_running = 0` at limit 1 and
both grant, producing peak 2. The same race applied to `max_running_tasks`.

Fix: on PostgreSQL, take `pg_advisory_xact_lock(hashtext('uao-claim:<tenant>'))`
for every candidate tenant (sorted, so multi-tenant claims cannot deadlock)
before the quota counts. The lock is transaction-scoped and released on commit.
SQLite is unchanged. Local verification cannot exercise this (no PostgreSQL);
the parametrized `test_cost_budget_and_capability_concurrency` on the
`distributed-postgres` CI job is the gate, and the fix must be judged there.

### test_worker_kill9 — test race (likely)

The victim ran 0.6 s tasks; the test waited for `running > 0`, then started two
replacement workers (seconds of enrollment) and only then killed the victim.
By then the victim could have finished everything it held, leaving nothing to
re-route and flaking `assert rerouted` / `lost >= 1` — exactly the assertions
that make the test meaningful. Under CPU contention the opposite timing
(lease expiry while replacements are still enrolling) is also possible.

Fix: 1.5 s tasks with a 5 s lease, and kill the victim immediately after
observing it running, before starting replacements. The in-flight window
(1.5 s) is an order of magnitude larger than the poll interval (0.1 s) plus
SIGKILL delivery, so a re-route is deterministic. No assertion weakened.

### test_worker_crash_recovery — bench race (likely)

`--kill-worker-step` SIGKILLed worker 0 at the submission midpoint regardless
of whether it held a lease, so `orphaned_tasks >= 1` was a race against task
completion (1.0 s work, 8 slots/worker, 6 wf/s offered).

Fix: the bench now waits (bounded 10 s, polling the DB) until worker 0 holds a
RUNNING task before killing it, and records `waited_for_running` in the
recovery output. If nothing is running within the bound it kills anyway and
records `waited_for_running: false`, so the evidence never overstates.

## After the fix

Repetition counts are recorded in the cycle report
(`X10_008_DIAGNOSIS_2026-12-19.md` in the goal workspace). PostgreSQL
verification of the claim-lock fix remains CI-gated and is **not** claimed here.
