"""Control-plane replicas and workers as separate OS processes (B-12.2, B-12.3, B-12.4)."""
import signal
import sqlite3
import time

import pytest

from uao.distributed.db import Database
from uao.distributed.harness import ProcCluster, fresh_database, wait_for

from .conftest import PG

pytestmark = pytest.mark.distributed


@pytest.fixture
def proc(tmp_path):
    dsn = fresh_database(PG, str(tmp_path))
    sink = str(tmp_path / "effects.db")
    c = ProcCluster(dsn, str(tmp_path), partitions=8, partition_ttl=2.0, node_ttl=4.0,
                    env={"UAO_EFFECT_SINK": sink})
    c.sink = sink
    yield c
    c.close()


def effects(sink):
    con = sqlite3.connect(sink)
    rows = con.execute("SELECT idem_key, node FROM effects").fetchall()
    con.close()
    return rows


def submit_batch(client, n, *, delay=0.3, timeout_s=2.0):
    ids = []
    for i in range(n):
        ids.append(client.post("/v1/workflows", {"name": f"order-{i}", "tasks": [
            {"name": "effect", "capability": "effect.idempotent", "input": {"delay_s": delay}, "timeout_s": timeout_s},
            {"name": "notify", "capability": "echo", "deps": ["effect"]}]})["workflow_id"])
    return ids


def all_done(client, ids):
    st = [client.get(f"/v1/workflows/{w}")["status"] for w in ids]
    return st if all(s in ("SUCCEEDED", "FAILED", "CANCELED") for s in st) else None


def test_worker_kill9_reroute_without_duplicate_effects(proc):
    proc.start_cp("cp-a")
    proc.start_cp("cp-b")
    c = proc.client("acme", ["submitter", "operator"])
    victim = proc.start_worker("w-victim", "acme", ["effect.idempotent", "echo"], concurrency=4)
    # Long in-flight window (1.5 s work, 5 s lease) and kill before starting replacements:
    # with 0.6 s tasks the victim could finish everything it held while w-2/w-3 enrolled,
    # leaving nothing to re-route and flaking the rerouted/lost assertions (UAO-X10-008).
    ids = submit_batch(c, 30, delay=1.5, timeout_s=5.0)
    wait_for(lambda: any(n["node_id"] == victim and n["running"] > 0 for n in c.get("/v1/nodes")), 30,
             msg="victim running tasks")
    proc.kill("w-victim")  # SIGKILL mid-task: no drain, no report
    proc.start_worker("w-2", "acme", ["effect.idempotent", "echo"], concurrency=3)
    proc.start_worker("w-3", "acme", ["effect.idempotent", "echo"], concurrency=3)
    statuses = wait_for(lambda: all_done(c, ids), 120, 0.5, msg="all workflows")
    failed = [c.get(f"/v1/workflows/{w}") for w, s in zip(ids, statuses) if s != "SUCCEEDED"]
    assert not failed, [(f["reason"], [(t["name"], t["error"], t["reason"]) for t in f["tasks"]]) for f in failed]
    eff = effects(proc.sink)
    keys = [k for k, _ in eff]
    assert len(keys) == len(set(keys)) == 30, "each external effect applied exactly once (deduplicated)"
    rerouted = [t for w in ids for t in c.get(f"/v1/workflows/{w}")["tasks"] if t["attempts"] > 1]
    assert rerouted, "some tasks must have been re-routed after the kill"
    db = Database(proc.dsn)
    lost = db.query("SELECT COUNT(*) AS n FROM attempts WHERE node_id=? AND status='LEASE_EXPIRED'", (victim,))[0]["n"]
    assert lost >= 1


def test_rolling_upgrade_with_drain(proc):
    proc.start_cp("cp-a")
    c = proc.client("acme", ["submitter", "operator"])
    old = [proc.start_worker(f"old-{i}", "acme", ["effect.idempotent", "echo"], version="0.1.0") for i in range(2)]
    ids = submit_batch(c, 16, delay=0.4, timeout_s=5)
    time.sleep(1.0)
    new = [proc.start_worker(f"new-{i}", "acme", ["effect.idempotent", "echo"], version="0.2.0") for i in range(2)]
    for i in range(2):
        proc.signal(f"old-{i}", signal.SIGTERM)  # graceful drain: finish in-flight, deregister
    for i in range(2):
        proc.procs[f"old-{i}"].wait(60)
    statuses = wait_for(lambda: all_done(c, ids), 90, 0.5)
    assert statuses.count("SUCCEEDED") == 16
    nodes = {n["node_id"]: n for n in c.get("/v1/nodes")}
    assert all(nodes[o]["status"] == "DEREGISTERED" for o in old)
    assert all(nodes[n]["status"] == "ACTIVE" for n in new)
    keys = [k for k, _ in effects(proc.sink)]
    assert len(keys) == len(set(keys)) == 16
    # after the upgrade the control plane can require the new version (restart replica with the policy)
    port = proc.urls["cp-a"].rsplit(":", 1)[1]
    proc.signal("cp-a", signal.SIGTERM)
    proc.procs["cp-a"].wait(20)
    proc.urls.clear()
    # same stable address (as behind a load balancer); workers reconnect transparently
    proc.start_cp("cp-a2", ["--min-worker-version", "0.2.0", "--port", port])
    c2 = proc.client("acme", ["submitter"])
    ids2 = submit_batch(c2, 2)
    statuses = wait_for(lambda: all_done(c2, ids2), 60, 0.5)
    assert statuses.count("SUCCEEDED") == 2
