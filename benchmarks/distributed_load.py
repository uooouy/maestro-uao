#!/usr/bin/env python3
"""Stepped load benchmark for the distributed runtime (Work ID UAO-X10-003, ADR-0022).

Starts real OS processes (control-plane replicas + workers) via ``ProcCluster`` against SQLite
or PostgreSQL (``--pg-dsn`` / ``UAO_TEST_PG_DSN``), drives an *open-loop* arrival rate per step,
then reads authoritative timestamps from the state store and reports p50/p95/p99.

Orchestration time is separated from capability time: the workload is a 2-task chain
``work`` (builtin ``sleep``, a known ``--work-s`` seconds) -> ``notify`` (``echo``), so

* ``e2e``            = workflow finished - workflow created
* ``capability``     = sum of known handler time on the critical path (= ``--work-s``)
* ``overhead``       = e2e - capability   (scheduling, leasing, dispatch, reporting, DB)
* ``dispatch_wait``  = first attempt lease - workflow created (queueing before execution)
* ``handoff``        = second task lease - first task finished (dependency hand-off)
* ``submit``         = client-observed POST /v1/workflows latency

Optionally ``--kill-worker-step N`` SIGKILLs one worker half-way through step N and reports the
recovery time: kill -> completion of the last task that the killed worker had leased. Recovery is
bounded by min(lease expiry = task timeout_s + lease grace,
max(node-liveness TTL, 10s renewal-silence floor)) + scheduler tick:
a silent node's leases are recovered early once heartbeat is stale beyond
node_ttl AND lease renewal is stale beyond max(node_ttl, 2x5s) (dual silence
with an independent renewal floor; UAO-X10-005, ADR-0030; see
TEST_EVIDENCE/phase4/load/x10-005/README.md).

All raw per-workflow samples are written with the summary so the numbers can be recomputed.
This is a SINGLE-HOST measurement: client, control plane, workers and database share the same
CPUs; it does not prove multi-host behaviour or capacity.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import signal
import statistics
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from uao.distributed.db import Database  # noqa: E402
from uao.distributed.harness import ProcCluster, fresh_database  # noqa: E402

TERMINAL = ("SUCCEEDED", "FAILED", "CANCELED")


def pct(values: list[float], p: float) -> float | None:
    """Nearest-rank percentile (no interpolation), so every reported value is a real sample."""
    if not values:
        return None
    s = sorted(values)
    k = max(0, min(len(s) - 1, int(-(-p * len(s) // 100)) - 1))
    return s[k]


def summary(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    ms = [v * 1000 for v in values]
    return {"n": len(ms), "p50_ms": round(pct(ms, 50), 2), "p95_ms": round(pct(ms, 95), 2),
            "p99_ms": round(pct(ms, 99), 2), "max_ms": round(max(ms), 2), "mean_ms": round(statistics.fmean(ms), 2)}


def proc_stats(pid: int) -> dict:
    """CPU seconds (user+sys) and RSS of one process from /proc (Linux only)."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        ticks = os.sysconf("SC_CLK_TCK")
        cpu = (int(fields[11]) + int(fields[12])) / ticks
        rss_kb = next(int(ln.split()[1]) for ln in Path(f"/proc/{pid}/status").read_text().splitlines()
                      if ln.startswith("VmRSS:"))
        return {"cpu_s": cpu, "rss_mb": round(rss_kb / 1024, 1)}
    except (OSError, StopIteration, IndexError, ValueError):
        return {"cpu_s": None, "rss_mb": None}


def environment(backend: str, args) -> dict:
    mem = None
    try:
        mem = round(int(next(ln for ln in Path("/proc/meminfo").read_text().splitlines()
                             if ln.startswith("MemTotal:")).split()[1]) / 1024 / 1024, 1)
    except (OSError, StopIteration):
        pass
    return {"python": platform.python_version(), "platform": platform.platform(), "machine": platform.machine(),
            "cpus": os.cpu_count(), "mem_gb": mem, "backend": backend, "hosts": 1,
            "topology": f"{args.replicas} control-plane process(es) + {args.workers} worker process(es) "
                        f"x concurrency {args.concurrency}, client and DB on the same host",
            "commit": os.environ.get("GITHUB_SHA") or _git_sha()}


def _git_sha() -> str | None:
    try:
        import subprocess
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parents[1],
                              capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return None


class Step:
    def __init__(self, rate: float, duration: float):
        self.rate, self.duration = rate, duration
        self.submits: list[tuple[str, float, float]] = []  # (workflow_id, t_submit, latency_s)
        self.errors: list[str] = []
        self.lock = threading.Lock()


def drive(client, step: Step, work_s: float, tag: str, on_half=None, task_timeout: float = 30.0) -> None:
    """Open-loop arrivals: request i is issued at t0 + i/rate regardless of earlier responses."""
    n = max(1, int(round(step.rate * step.duration)))
    t0 = time.monotonic()
    half_fired = False

    def one(i: int) -> None:
        body = {"name": f"{tag}-{i}", "tasks": [
            {"name": "work", "capability": "sleep", "input": {"seconds": work_s}, "timeout_s": task_timeout},
            {"name": "notify", "capability": "echo", "deps": ["work"], "timeout_s": task_timeout}]}
        s = time.time()
        try:
            wid = client.post("/v1/workflows", body)["workflow_id"]
            with step.lock:
                step.submits.append((wid, s, time.time() - s))
        except Exception as e:  # recorded, never hidden
            with step.lock:
                step.errors.append(f"{type(e).__name__}: {e}"[:200])

    with ThreadPoolExecutor(max_workers=min(64, max(4, int(step.rate * 2)))) as pool:
        for i in range(n):
            delay = t0 + i / step.rate - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            if on_half and not half_fired and i >= n // 2:
                half_fired = True
                on_half()
            pool.submit(one, i)


def analyse(db: Database, step: Step, work_s: float, drain_timeout: float) -> dict:
    ids = [w for w, _, _ in step.submits]
    t_end = time.time() + drain_timeout
    rows: dict[str, dict] = {}
    while time.time() < t_end:
        rows = {}
        for chunk in range(0, len(ids), 500):
            part = ids[chunk:chunk + 500]
            q = "SELECT workflow_id, status, created_at, updated_at FROM workflows WHERE workflow_id IN (%s)" % \
                ",".join("?" * len(part))
            for r in db.query(q, tuple(part)):
                rows[r["workflow_id"]] = dict(r)
        if len(rows) == len(ids) and all(r["status"] in TERMINAL for r in rows.values()):
            break
        time.sleep(0.5)
    done = [r for r in rows.values() if r["status"] in TERMINAL]
    e2e, overhead, dispatch, handoff, samples = [], [], [], [], []
    for r in done:
        att = db.query("SELECT t.name, a.started_at, a.finished_at, a.status FROM attempts a JOIN tasks t"
                       " ON t.task_id=a.task_id WHERE t.workflow_id=? ORDER BY a.id", (r["workflow_id"],))
        work = [a for a in att if a["name"] == "work"]
        notify = [a for a in att if a["name"] == "notify"]
        finished = max([a["finished_at"] for a in att if a["finished_at"]] or [r["updated_at"]])
        total = finished - r["created_at"]
        s = {"wf": r["workflow_id"], "status": r["status"], "e2e_s": round(total, 4)}
        if r["status"] == "SUCCEEDED":
            e2e.append(total)
            overhead.append(total - work_s)
        if work:
            dispatch.append(work[0]["started_at"] - r["created_at"])
            s["dispatch_s"] = round(work[0]["started_at"] - r["created_at"], 4)
        if work and notify and work[-1]["finished_at"]:
            handoff.append(notify[0]["started_at"] - work[-1]["finished_at"])
            s["handoff_s"] = round(notify[0]["started_at"] - work[-1]["finished_at"], 4)
        samples.append(s)
    statuses: dict[str, int] = {}
    for r in rows.values():
        statuses[r["status"]] = statuses.get(r["status"], 0) + 1
    span = (max(r["updated_at"] for r in done) - min(r["created_at"] for r in done)) if done else 0
    return {"offered_rate_wf_s": step.rate, "duration_s": step.duration, "submitted": len(ids),
            "submit_errors": len(step.errors), "submit_error_samples": step.errors[:5],
            "statuses": statuses, "not_terminal_after_drain": len(ids) - len(done),
            "throughput_wf_s": round(len(done) / span, 2) if span else None,
            "submit": summary([x for _, _, x in step.submits]), "e2e": summary(e2e),
            "orchestration_overhead": summary(overhead), "dispatch_wait": summary(dispatch),
            "dependency_handoff": summary(handoff), "samples": samples}


def recovery(db: Database, node_id: str, killed_at: float) -> dict:
    rows = db.query("SELECT DISTINCT task_id FROM attempts WHERE node_id=? AND status<>'SUCCEEDED'", (node_id,))
    orphaned = [r["task_id"] for r in rows]
    finishes, per_task = [], []
    for t in orphaned:
        r = db.query_one("SELECT MIN(a.started_at) AS s, MAX(a.finished_at) AS f, MAX(t.timeout_s) AS timeout_s"
                         " FROM attempts a JOIN tasks t ON t.task_id=a.task_id WHERE a.task_id=? AND a.node_id<>?"
                         " AND a.status='SUCCEEDED'", (t, node_id))
        if r and r["f"]:
            finishes.append(r["f"])
            per_task.append({"task_id": t, "timeout_s": r["timeout_s"], "re_leased_after_s": round(r["s"] - killed_at, 3),
                             "completed_after_s": round(r["f"] - killed_at, 3)})
    return {"killed_node": node_id, "orphaned_tasks": len(orphaned), "recovered_tasks": len(finishes),
            "recovery_s": round(max(finishes) - killed_at, 3) if finishes else None, "tasks": per_task}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--rates", default="2,5,10,20", help="comma-separated offered workflow rates (wf/s)")
    ap.add_argument("--duration", type=float, default=15.0, help="seconds per step")
    ap.add_argument("--work-s", type=float, default=0.05, help="known capability time of the first task")
    ap.add_argument("--replicas", type=int, default=1)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--partitions", type=int, default=8)
    ap.add_argument("--task-timeout", type=float, default=30.0,
                    help="timeout_s of the work task; bounds lease-expiry recovery after a worker crash")
    ap.add_argument("--drain-timeout", type=float, default=120.0)
    ap.add_argument("--kill-worker-step", type=int, default=None, help="1-based step index for SIGKILL of worker 0")
    ap.add_argument("--pg-dsn", default=os.environ.get("UAO_TEST_PG_DSN"))
    ap.add_argument("--workdir")
    ap.add_argument("-o", "--output", help="write full JSON (summary + raw samples)")
    a = ap.parse_args(argv)
    rates = [float(x) for x in a.rates.split(",") if x.strip()]
    workdir = a.workdir or tempfile.mkdtemp(prefix="uao-load-")
    Path(workdir).mkdir(parents=True, exist_ok=True)
    backend = "postgresql" if a.pg_dsn else "sqlite"
    dsn = fresh_database(a.pg_dsn or None, workdir)  # "" forces SQLite
    pc = ProcCluster(dsn, workdir, partitions=a.partitions, partition_ttl=2.0, node_ttl=4.0)
    out = {"benchmark": "uao-load", "work_id": "UAO-X10-003", "environment": environment(backend, a),
           "params": {k: v for k, v in vars(a).items() if k not in ("pg_dsn", "output", "workdir")}, "steps": []}
    try:
        for i in range(a.replicas):
            pc.start_cp(f"cp-{i + 1}")
        nodes = [pc.start_worker(f"w-{i}", "bench", ["sleep", "echo"], concurrency=a.concurrency)
                 for i in range(a.workers)]
        client = pc.client("bench", ["submitter"])
        db = Database(dsn)
        warm = Step(2, 1.0)
        drive(client, warm, a.work_s, "warmup")
        analyse(db, warm, a.work_s, 30)
        for idx, rate in enumerate(rates, start=1):
            step = Step(rate, a.duration)
            killed: dict = {}

            def kill_one() -> None:
                # Kill only while w-0 actually holds a lease, so orphaned_tasks >= 1 is
                # deterministic rather than a race against task completion (UAO-X10-008).
                # Bounded: if no task is running within 10 s, kill anyway and say so.
                deadline = time.time() + 10.0
                killed["waited_for_running"] = False
                while time.time() < deadline:
                    n = db.query_one("SELECT COUNT(*) AS n FROM tasks WHERE lease_owner=? AND status='RUNNING'",
                                     (nodes[0],))["n"]
                    if n:
                        killed["waited_for_running"] = True
                        break
                    time.sleep(0.02)
                killed["at"] = time.time()
                pc.kill("w-0")

            before = {n: proc_stats(p.pid) for n, p in pc.procs.items()}
            t_wall = time.time()
            drive(client, step, a.work_s, f"s{idx}", on_half=kill_one if a.kill_worker_step == idx else None,
              task_timeout=a.task_timeout)
            res = analyse(db, step, a.work_s, a.drain_timeout)
            wall = time.time() - t_wall
            after = {n: proc_stats(p.pid) for n, p in pc.procs.items()}
            res["resources"] = {n: {"cpu_util_pct": round(100 * (after[n]["cpu_s"] - before[n]["cpu_s"]) / wall, 1)
                                    if after[n]["cpu_s"] is not None and before[n]["cpu_s"] is not None else None,
                                    "rss_mb": after[n]["rss_mb"]} for n in pc.procs}
            if killed:
                res["recovery"] = recovery(db, nodes[0], killed["at"])
                res["recovery"]["waited_for_running"] = killed.get("waited_for_running", False)
                # keep capacity constant for later steps: replace the killed worker with a fresh node
                pc.start_worker("w-0r", "bench", ["sleep", "echo"], concurrency=a.concurrency)
                res["replacement_worker"] = "w-0r"
            out["steps"].append(res)
            brief = {k: res[k] for k in ("offered_rate_wf_s", "submitted", "statuses", "throughput_wf_s")}
            brief["e2e_p50/p95/p99_ms"] = [res["e2e"].get(x) for x in ("p50_ms", "p95_ms", "p99_ms")]
            brief["overhead_p50/p95/p99_ms"] = [res["orchestration_overhead"].get(x)
                                                 for x in ("p50_ms", "p95_ms", "p99_ms")]
            if "recovery" in res:
                brief["recovery"] = res["recovery"]
            print(json.dumps(brief), flush=True)
    finally:
        pc.close()
    text = json.dumps(out, indent=1, sort_keys=False) + "\n"
    if a.output:
        Path(a.output).write_text(text, encoding="utf-8")
    failed = sum(s["not_terminal_after_drain"] + s["submit_errors"] for s in out["steps"])
    return 1 if failed else 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    sys.exit(main())
