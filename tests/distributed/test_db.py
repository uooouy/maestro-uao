import sqlite3

import pytest

from uao.distributed import audit
from uao.distributed.db import Database
from uao.distributed.migrations import MIGRATIONS, current_version, migrate


def test_migrations_idempotent_and_versioned(dsn):
    db = Database(dsn)
    first = migrate(db, partitions=8)
    assert first == [m[0] for m in MIGRATIONS]
    assert migrate(db, partitions=8) == []
    assert current_version(db) == MIGRATIONS[-1][0]
    assert db.query_one("SELECT COUNT(*) AS n FROM cp_partitions")["n"] == 8
    # partitions can be added, never removed
    migrate(db, partitions=12)
    assert db.query_one("SELECT COUNT(*) AS n FROM cp_partitions")["n"] == 12


def test_audit_chain_append_only(dsn):
    db = Database(dsn)
    migrate(db)
    for i in range(5):
        audit.record(db, actor="t", action="a", tenant_id="x", target=str(i), detail={"api_key": "sk-abcdefghijklmnop12"})
    v = audit.verify(db)
    assert v == {"ok": True, "records": 5, "broken_at": None}
    row = db.query_one("SELECT detail FROM audit ORDER BY seq LIMIT 1")
    assert "sk-abcdef" not in row["detail"] and "REDACTED" in row["detail"]
    with pytest.raises(Exception):
        with db.tx() as c:
            c.execute("UPDATE audit SET actor='evil' WHERE seq=1")
    with pytest.raises(Exception):
        with db.tx() as c:
            c.execute("DELETE FROM audit")
    assert audit.verify(db)["ok"]


def test_audit_tamper_detected_on_offline_copy(tmp_path):
    path = str(tmp_path / "a.db")
    db = Database(path)
    migrate(db)
    for i in range(3):
        audit.record(db, actor="t", action="a", target=str(i))
    db.close()
    copy = str(tmp_path / "copy.db")
    src = sqlite3.connect(path)
    dst = sqlite3.connect(copy)
    src.backup(dst)
    src.close()
    # an attacker with raw file access removes the trigger in a copy and edits a record
    dst.execute("DROP TRIGGER audit_no_update")
    dst.execute("UPDATE audit SET actor='evil' WHERE seq=2")
    dst.commit()
    dst.close()
    v = audit.verify(Database(copy))
    assert v["ok"] is False and v["broken_at"] == 2


def test_frozen_transaction_holder_is_aborted_and_locks_released(pg_dsn):
    """A frozen replica inside a transaction must not block lease takeover forever (PostgreSQL)."""
    import threading
    import time as _t
    from uao.distributed.migrations import migrate
    migrate(Database(pg_dsn), partitions=2)
    frozen = Database(pg_dsn, idle_tx_timeout_ms=800)
    conn = frozen._conn()
    cur = conn.cursor()
    cur.execute("BEGIN")
    cur.execute("SELECT * FROM cp_partitions WHERE part=0 FOR UPDATE")  # then the process "freezes"
    other = Database(pg_dsn)
    t0 = _t.time()
    done = threading.Event()

    def takeover():
        with other.tx(lock=True) as c:
            c.execute("UPDATE cp_partitions SET owner='cp-new', epoch=epoch+1 WHERE part=0")
        done.set()

    th = threading.Thread(target=takeover, daemon=True)
    th.start()
    assert done.wait(10), "takeover blocked by frozen lock holder"
    waited = _t.time() - t0
    assert 0.5 < waited < 5
    assert other.query_one("SELECT owner FROM cp_partitions WHERE part=0")["owner"] == "cp-new"


def _artifact_columns(db):
    if db.dialect == "postgresql":
        rows = db.query("SELECT column_name AS name FROM information_schema.columns WHERE table_name='artifacts'")
    else:
        rows = db.query("PRAGMA table_info(artifacts)")
    return {r["name"] for r in rows}


def _rewind_to_v2(db):
    """Drop V3's columns/indexes and its version row: the exact schema state of a V2 database."""
    with db.tx() as c:
        c.execute("DROP INDEX IF EXISTS ix_artifacts_wf")
        c.execute("DROP INDEX IF EXISTS ix_artifacts_task")
        c.execute("ALTER TABLE artifacts DROP COLUMN created_by")
        c.execute("ALTER TABLE artifacts DROP COLUMN provenance")
        c.execute("DELETE FROM schema_migrations WHERE version=3")


def test_migration_v3_upgrade_from_v2(dsn):
    db = Database(dsn)
    migrate(db, partitions=2)
    _rewind_to_v2(db)
    assert current_version(db) == 2
    assert not {"created_by", "provenance"} & _artifact_columns(db)
    assert migrate(db, partitions=2) == [3]
    assert current_version(db) == 3
    assert {"created_by", "provenance"} <= _artifact_columns(db)
    assert migrate(db, partitions=2) == []


def test_migration_v3_rerun_after_crash_between_ddl_and_registration(dsn):
    """Crash after V3 DDL executed but before the version row: startup must converge, not wedge."""
    db = Database(dsn)
    migrate(db, partitions=2)
    # full DDL present, registration missing (the pre-fix crash window)
    with db.tx() as c:
        c.execute("DELETE FROM schema_migrations WHERE version=3")
    assert migrate(db, partitions=2) == [3]
    assert {"created_by", "provenance"} <= _artifact_columns(db)
    assert migrate(db, partitions=2) == []
    # partial DDL: one column and one index missing, registration missing
    with db.tx() as c:
        c.execute("DROP INDEX IF EXISTS ix_artifacts_task")
        c.execute("ALTER TABLE artifacts DROP COLUMN provenance")
        c.execute("DELETE FROM schema_migrations WHERE version=3")
    assert migrate(db, partitions=2) == [3]
    assert {"created_by", "provenance"} <= _artifact_columns(db)
    assert migrate(db, partitions=2) == []
