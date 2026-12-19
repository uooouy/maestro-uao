"""Additive, versioned schema migrations (ADR-0006).

Rules: migrations are append-only. A migration is never edited or removed after
release; schema changes are new versions. Columns/tables are never dropped by a
migration (deprecation without deletion, GOVERNANCE.md).
"""
from __future__ import annotations

import time

from .db import Database

_TYPES = {
    "sqlite": {"ID": "INTEGER PRIMARY KEY AUTOINCREMENT", "TS": "REAL", "BIG": "INTEGER"},
    "postgresql": {"ID": "BIGSERIAL PRIMARY KEY", "TS": "DOUBLE PRECISION", "BIG": "BIGINT"},
}

V1 = """
CREATE TABLE IF NOT EXISTS cp_partitions (
  part INTEGER PRIMARY KEY, owner TEXT, epoch {BIG} NOT NULL DEFAULT 0, lease_until {TS} NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS cp_decisions (
  id {ID}, part INTEGER NOT NULL, epoch {BIG} NOT NULL, owner TEXT NOT NULL, kind TEXT NOT NULL, ref TEXT, at {TS});
CREATE INDEX IF NOT EXISTS ix_decisions_part ON cp_decisions(part, id);
CREATE TABLE IF NOT EXISTS cp_members (
  member_id TEXT PRIMARY KEY, address TEXT, version TEXT, started_at {TS}, last_seen {TS});
CREATE TABLE IF NOT EXISTS tenants (
  tenant_id TEXT PRIMARY KEY, name TEXT, quotas TEXT NOT NULL DEFAULT '{{}}', created_at {TS}, disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS api_tokens (
  token_hash TEXT PRIMARY KEY, token_id TEXT UNIQUE, tenant_id TEXT NOT NULL, principal TEXT NOT NULL,
  roles TEXT NOT NULL, attrs TEXT NOT NULL DEFAULT '{{}}', created_at {TS}, expires_at {TS}, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS enrollment_tokens (
  token_hash TEXT PRIMARY KEY, token_id TEXT UNIQUE, tenant_id TEXT NOT NULL, pool TEXT NOT NULL,
  labels TEXT NOT NULL DEFAULT '{{}}', trust TEXT NOT NULL DEFAULT 'standard', created_by TEXT,
  created_at {TS}, expires_at {TS}, max_uses INTEGER NOT NULL DEFAULT 1, uses INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS nodes (
  node_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, token_hash TEXT NOT NULL, pool TEXT NOT NULL,
  labels TEXT NOT NULL, capabilities TEXT NOT NULL, resources TEXT NOT NULL DEFAULT '{{}}',
  version TEXT, status TEXT NOT NULL, max_concurrency INTEGER NOT NULL DEFAULT 1,
  registered_at {TS}, last_heartbeat {TS}, enrolled_with TEXT);
CREATE TABLE IF NOT EXISTS workflows (
  workflow_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, part INTEGER NOT NULL, name TEXT, status TEXT NOT NULL,
  spec TEXT NOT NULL, created_by TEXT, created_at {TS}, updated_at {TS}, deadline {TS}, priority INTEGER NOT NULL DEFAULT 0,
  version {BIG} NOT NULL DEFAULT 0, result TEXT, reason TEXT, request_key TEXT, trace_id TEXT,
  dirty INTEGER NOT NULL DEFAULT 1, next_check {TS} NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS ux_workflows_request ON workflows(tenant_id, request_key);
CREATE INDEX IF NOT EXISTS ix_workflows_part ON workflows(part, status);
CREATE TABLE IF NOT EXISTS tasks (
  task_id TEXT PRIMARY KEY, workflow_id TEXT NOT NULL, tenant_id TEXT NOT NULL, part INTEGER NOT NULL,
  name TEXT NOT NULL, capability TEXT NOT NULL, status TEXT NOT NULL, deps TEXT NOT NULL DEFAULT '[]',
  input TEXT, output TEXT, error TEXT, constraints TEXT NOT NULL DEFAULT '{{}}',
  idempotent INTEGER NOT NULL DEFAULT 1, idem_key TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3, retry_at {TS}, lease_owner TEXT, lease_epoch {BIG} NOT NULL DEFAULT 0,
  lease_until {TS}, priority INTEGER NOT NULL DEFAULT 0, timeout_s {TS} NOT NULL DEFAULT 60,
  compensation TEXT, fallback TEXT, requires_approval INTEGER NOT NULL DEFAULT 0, checkpoint TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT 'normal', reason TEXT,
  created_at {TS}, updated_at {TS}, version {BIG} NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_tasks_ready ON tasks(status, tenant_id, priority);
CREATE INDEX IF NOT EXISTS ix_tasks_wf ON tasks(workflow_id);
CREATE INDEX IF NOT EXISTS ix_tasks_part ON tasks(part, status);
CREATE TABLE IF NOT EXISTS attempts (
  id {ID}, task_id TEXT NOT NULL, attempt INTEGER NOT NULL, node_id TEXT, lease_epoch {BIG},
  started_at {TS}, finished_at {TS}, status TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS ix_attempts_task ON attempts(task_id);
CREATE TABLE IF NOT EXISTS effects (
  idem_key TEXT PRIMARY KEY, task_id TEXT NOT NULL, tenant_id TEXT NOT NULL, node_id TEXT, lease_epoch {BIG},
  result TEXT, created_at {TS});
CREATE TABLE IF NOT EXISTS outbox (
  id {ID}, tenant_id TEXT NOT NULL, part INTEGER NOT NULL, topic TEXT NOT NULL, subject TEXT,
  payload TEXT NOT NULL, created_at {TS}, status TEXT NOT NULL DEFAULT 'PENDING', attempts INTEGER NOT NULL DEFAULT 0,
  next_at {TS} NOT NULL DEFAULT 0, last_error TEXT, event_id TEXT UNIQUE NOT NULL, trace_id TEXT);
CREATE INDEX IF NOT EXISTS ix_outbox_pending ON outbox(status, part, next_at);
CREATE TABLE IF NOT EXISTS deliveries (
  event_id TEXT NOT NULL, sub_id TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  next_at {TS} NOT NULL DEFAULT 0, last_error TEXT, PRIMARY KEY(event_id, sub_id));
CREATE TABLE IF NOT EXISTS inbox (
  consumer TEXT NOT NULL, message_id TEXT NOT NULL, received_at {TS}, PRIMARY KEY(consumer, message_id));
CREATE TABLE IF NOT EXISTS dead_letters (
  id {ID}, source TEXT NOT NULL, ref_id TEXT NOT NULL, tenant_id TEXT, payload TEXT, error TEXT,
  created_at {TS}, status TEXT NOT NULL DEFAULT 'OPEN', resolved_by TEXT, resolved_at {TS});
CREATE TABLE IF NOT EXISTS subscriptions (
  sub_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, url TEXT NOT NULL, secret_ref TEXT, topics TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, created_at {TS});
CREATE TABLE IF NOT EXISTS audit (
  seq {ID}, at {TS} NOT NULL, tenant_id TEXT, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT,
  detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_head (id INTEGER PRIMARY KEY, hash TEXT NOT NULL, seq {BIG} NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
  approval_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, subject_type TEXT NOT NULL, subject_id TEXT NOT NULL,
  command_hash TEXT NOT NULL, required TEXT NOT NULL, decisions TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL,
  requested_by TEXT, created_at {TS}, expires_at {TS}, reason TEXT);
CREATE TABLE IF NOT EXISTS spans (
  span_id TEXT PRIMARY KEY, trace_id TEXT NOT NULL, parent_id TEXT, name TEXT NOT NULL, service TEXT,
  start_at {TS}, end_at {TS}, status TEXT, attrs TEXT, tenant_id TEXT);
CREATE INDEX IF NOT EXISTS ix_spans_trace ON spans(trace_id);
CREATE TABLE IF NOT EXISTS checkpoints (
  id {ID}, workflow_id TEXT NOT NULL, at {TS}, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS knowledge (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT, content TEXT NOT NULL,
  source TEXT NOT NULL, trust TEXT NOT NULL, provenance TEXT NOT NULL, created_at {TS}, valid_until {TS},
  supersedes TEXT);
CREATE TABLE IF NOT EXISTS artifacts (
  id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, workflow_id TEXT, task_id TEXT, name TEXT, sha256 TEXT NOT NULL,
  size {BIG}, media_type TEXT, location TEXT, created_at {TS});
CREATE TABLE IF NOT EXISTS entities (
  entity_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, etype TEXT NOT NULL, ekey TEXT NOT NULL, attrs TEXT NOT NULL,
  created_at {TS}, updated_at {TS}, version {BIG} NOT NULL DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS ux_entities_key ON entities(tenant_id, etype, ekey);
CREATE TABLE IF NOT EXISTS usage (
  tenant_id TEXT NOT NULL, scope TEXT NOT NULL, window_start {TS} NOT NULL, used {TS} NOT NULL DEFAULT 0,
  PRIMARY KEY(tenant_id, scope, window_start));
"""

AUDIT_GUARD = {
    "sqlite": """
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
""",
    "postgresql": """
CREATE OR REPLACE FUNCTION uao_audit_append_only() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'audit is append-only'; END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS audit_no_update ON audit;
CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE ON audit FOR EACH ROW EXECUTE FUNCTION uao_audit_append_only();
""",
}

V2 = """
CREATE TABLE IF NOT EXISTS task_policies (
  task_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, approval TEXT, executor TEXT, created_at {TS});
CREATE TABLE IF NOT EXISTS human_tasks (
  htask_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE, workflow_id TEXT NOT NULL,
  part INTEGER NOT NULL, title TEXT NOT NULL, spec TEXT NOT NULL, assignee TEXT, assignee_role TEXT, level INTEGER
  NOT NULL DEFAULT 0, status TEXT NOT NULL, due_at {TS}, history TEXT NOT NULL DEFAULT '[]', output TEXT,
  created_at {TS}, updated_at {TS}, version {BIG} NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_human_tasks_assignee ON human_tasks(tenant_id, assignee, status);
CREATE INDEX IF NOT EXISTS ix_human_tasks_due ON human_tasks(part, status, due_at);
CREATE TABLE IF NOT EXISTS entity_links (
  tenant_id TEXT NOT NULL, src TEXT NOT NULL, rel TEXT NOT NULL, dst TEXT NOT NULL, created_at {TS},
  created_by TEXT, PRIMARY KEY(tenant_id, src, rel, dst));
CREATE INDEX IF NOT EXISTS ix_entity_links_dst ON entity_links(tenant_id, dst);
CREATE TABLE IF NOT EXISTS plans (
  plan_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, goal TEXT NOT NULL, status TEXT NOT NULL, plan TEXT NOT NULL,
  validation TEXT NOT NULL, created_by TEXT, created_at {TS}, workflow_id TEXT, plan_hash TEXT NOT NULL);
"""

# V3 is applied by _apply_v3(), not as a plain script: ADD COLUMN has no IF NOT EXISTS on SQLite, so a
# crash after the DDL but before the version row was recorded used to make every later startup fail with
# "duplicate column". _apply_v3 checks column existence per dialect and runs DDL + version registration in
# one transaction, so re-running after any partial crash converges instead of wedging the control plane.
V3_COLUMNS = ("created_by", "provenance")
V3_INDEXES = (
    "CREATE INDEX IF NOT EXISTS ix_artifacts_wf ON artifacts(tenant_id, workflow_id, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_artifacts_task ON artifacts(tenant_id, task_id)",
)


def _apply_v3(db: Database, c) -> None:
    """Idempotent V3 DDL inside the caller's transaction (see V3_COLUMNS note above)."""
    if db.dialect == "postgresql":
        for col in V3_COLUMNS:
            c.execute(f"ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS {col} TEXT")
    else:
        have = {r["name"] for r in c.execute("PRAGMA table_info(artifacts)").all()}
        for col in V3_COLUMNS:
            if col not in have:
                c.execute(f"ALTER TABLE artifacts ADD COLUMN {col} TEXT")
    for stmt in V3_INDEXES:
        c.execute(stmt)


MIGRATIONS: list[tuple[int, str, object]] = [
    (1, "core distributed state", lambda d: V1.format(**_TYPES[d]) + AUDIT_GUARD[d]),
    (2, "enterprise, human tasks, planning, task policies", lambda d: V2.format(**_TYPES[d])),
    # V3 DDL is dialect-checked and transactional (_apply_v3); the script slot is unused for it.
    (3, "artifact provenance (UAO-X04-001)", None),
]


def migrate(db: Database, *, partitions: int = 16) -> list[int]:
    """Apply pending migrations. Safe to run concurrently from several replicas."""
    applied: list[int] = []
    big = _TYPES[db.dialect]["TS"]
    db.execute_script(
        f"CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT, applied_at {big})")
    if db.dialect == "postgresql":
        lock_cm = _pg_advisory(db)
    else:
        lock_cm = None
    try:
        done = {r["version"] for r in db.query("SELECT version FROM schema_migrations")}
        for version, name, sql in MIGRATIONS:
            if version in done:
                continue
            if version == 3:
                # DDL + version row in one transaction (atomic registration), with per-dialect column
                # checks so a legacy partial application (DDL done, version row missing) also converges.
                # SQLite: BEGIN IMMEDIATE serializes concurrent migrators; PostgreSQL: the session
                # advisory lock above plus transactional DDL.
                with db.tx(lock=True) as c:
                    if c.execute("SELECT 1 FROM schema_migrations WHERE version=?", (version,)).one() is None:
                        _apply_v3(db, c)
                        c.execute("INSERT INTO schema_migrations(version, name, applied_at) VALUES (?,?,?)",
                                  (version, name, time.time()))
                        applied.append(version)
                continue
            db.execute_script(sql(db.dialect))  # type: ignore[operator]
            with db.tx(lock=True) as c:
                if c.execute("SELECT 1 FROM schema_migrations WHERE version=?", (version,)).one() is None:
                    c.execute("INSERT INTO schema_migrations(version, name, applied_at) VALUES (?,?,?)",
                              (version, name, time.time()))
                    applied.append(version)
        with db.tx(lock=True) as c:
            have = c.execute("SELECT COUNT(*) FROM cp_partitions").scalar() or 0
            for p in range(int(have), partitions):  # partitions=0 -> do not seed (restore)
                c.execute("INSERT INTO cp_partitions(part, owner, epoch, lease_until) VALUES (?,?,?,?)",
                          (p, None, 0, 0))
            if partitions and c.execute("SELECT 1 FROM audit_head WHERE id=1").one() is None:
                c.execute("INSERT INTO audit_head(id, hash, seq) VALUES (1, ?, 0)", ("0" * 64,))
    finally:
        if lock_cm is not None:
            db.execute_script("SELECT pg_advisory_unlock(424242)")
    return applied


def _pg_advisory(db: Database) -> bool:
    db.execute_script("SELECT pg_advisory_lock(424242)")
    return True


def current_version(db: Database) -> int:
    return int(db.query_one("SELECT COALESCE(MAX(version),0) AS v FROM schema_migrations")["v"])
