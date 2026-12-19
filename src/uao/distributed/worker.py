"""Worker node runtime (B-6.B, ADR-0009).

A worker is a separate process (possibly on another host or site). It enrolls
with a one-time enrollment token, receives a node identity, heartbeats its
resources, long-polls for leased tasks, renews leases while executing, and
reports results fenced by ``lease_epoch``.

Partition tolerance: results are written to a local SQLite buffer *before* they
are sent (store-and-forward). If the control plane is unreachable the worker
keeps running its current tasks and forwards reports when connectivity returns.
A report rejected with 409 means the lease was reassigned; the result is
discarded locally (the new holder's result is authoritative).

    python -m uao.distributed.worker --cp http://127.0.0.1:8700 --enroll-token-file tok \
        --state-dir /var/lib/uao-worker --capabilities echo,sleep --labels rack=r12  # informational; site comes from the enrollment token
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import signal
import sqlite3
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .. import __version__
from .handlers import BUILTIN_HANDLERS, HandlerError, TaskContext, reject_revealed_artifact
from .http import Client, HTTPError
from .limits import MAX_LEASE_RENEW_INTERVAL_S
from .secret_provider import SecretProvider, scrub
from .tracing import Tracer, parse_traceparent

log = logging.getLogger("uao.worker")


@dataclass
class WorkerConfig:
    cp_urls: list[str]
    state_dir: str
    enrollment_token: str | None = None
    capabilities: list[str] = field(default_factory=lambda: ["echo"])
    labels: dict[str, str] = field(default_factory=dict)
    max_concurrency: int = 2
    version: str = __version__
    heartbeat_s: float = 2.0
    poll_wait_s: float = 2.0
    forward_s: float = 0.5
    # sent (acknowledged) reports kept in buffer.db for local forensics; older sent
    # reports are pruned so disk use is bounded. Unsent reports are never pruned.
    # 0 keeps none; negative disables pruning (unbounded, operator opt-out).
    buffer_retention: int = 1000
    ca: str | None = None
    cert: str | None = None
    key: str | None = None
    handlers: dict[str, Callable[[TaskContext], Any]] = field(default_factory=dict)
    secrets_policy: str | None = None  # worker-local secret policy (ADR-0028); None = no secrets on this node
    secrets_dir: str | None = None


class Worker:
    def __init__(self, cfg: WorkerConfig):
        self.cfg = cfg
        Path(cfg.state_dir).mkdir(parents=True, exist_ok=True)
        self.handlers = {**BUILTIN_HANDLERS, **cfg.handlers}
        unknown = [c for c in cfg.capabilities if c not in self.handlers]
        if unknown:
            raise ValueError(f"no handler for capabilities {unknown}")
        # fail closed before enrolling: an unsafe or malformed policy stops the worker
        self.secrets = SecretProvider(cfg.secrets_policy, cfg.secrets_dir) if cfg.secrets_policy else None
        self.buf_path = os.path.join(cfg.state_dir, "buffer.db")
        self._init_buffer()
        self.node_id, self.token = self._identity()
        self.client = Client(cfg.cp_urls, self.token, ca=cfg.ca, cert=cfg.cert, key=cfg.key, timeout=10, retries=0)
        self.tracer = Tracer(None, service=f"worker/{self.node_id}")
        self.draining = threading.Event()
        self.stopped = threading.Event()
        self.crashed = threading.Event()
        self.running: dict[str, TaskContext] = {}
        self._lock = threading.Lock()
        # leased tasks not yet finished (counted from the moment the lease response arrives, before the
        # executor thread registers in self.running, so drain never misses a just-leased task)
        self._inflight = 0
        self._slots = threading.Condition()
        self.stats = {"executed": 0, "reported": 0, "stale_discarded": 0, "buffered_while_offline": 0,
                      "cp_unreachable": 0, "lease_requests": 0, "reports_pruned": 0,
                      "secret_values_scrubbed": 0}
        self.cp_reachable = True

    # ------------------------------------------------------------ identity & buffer
    def _db(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.buf_path, timeout=30, isolation_level=None)
        # effective only for a fresh database file: pruning can then return freed
        # pages to the OS via incremental_vacuum. A legacy file (auto_vacuum=NONE)
        # keeps freed pages on the freelist for reuse until an operator VACUUM.
        c.execute("PRAGMA auto_vacuum=INCREMENTAL")
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def _init_buffer(self) -> None:
        c = self._db()
        c.execute("CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, epoch INTEGER,"
                  " kind TEXT, payload TEXT, created_at REAL, sent INTEGER DEFAULT 0, outcome TEXT)")
        # pending scans (forward loop, drain) must not walk every report ever sent;
        # IF NOT EXISTS doubles as the migration for pre-existing buffer.db files
        c.execute("CREATE INDEX IF NOT EXISTS idx_reports_sent_id ON reports(sent, id)")
        self._prune_sent(c)  # bound a legacy backlog once at startup
        c.close()

    def _prune_sent(self, c: sqlite3.Connection) -> int:
        """Delete acknowledged reports beyond the retention bound; never touch unsent ones.

        A report is sent=1 only after the control plane answered (accepted, or a
        terminal 409/404/error outcome), so deleting it cannot lose an unreported
        result or break dedup/resume: exactly-once effect rests on the CP lease
        epoch, not on the local copy. One DELETE statement is atomic — a crash
        mid-prune rolls back or commits whole, never a partial unsafe state.

        Pruning is housekeeping, never fatal: a failure is logged and retried
        on the next pass, so it cannot block worker startup (_init_buffer) or
        kill the forward loop.
        """
        keep = self.cfg.buffer_retention
        if keep < 0:
            return 0
        try:
            cur = c.execute(
                "DELETE FROM reports WHERE sent=1 AND id NOT IN"
                " (SELECT id FROM reports WHERE sent=1 ORDER BY id DESC LIMIT ?)", (keep,))
        except Exception:
            log.warning("buffer prune failed; will retry on a later pass", exc_info=True)
            return 0
        n = cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
        if n:
            stats = getattr(self, "stats", None)  # _init_buffer prunes before stats exist
            if stats is not None:
                stats["reports_pruned"] = stats.get("reports_pruned", 0) + n
            try:
                # executescript runs the pragma to completion on every supported
                # Python: a bare execute() frees only one page, and on Python 3.11
                # .fetchall() does not step incremental_vacuum to completion
                # either (CI test(3.11): freelist_count stayed 327). Atomicity is
                # unaffected: this connection is autocommit (isolation_level=None),
                # so the single DELETE above already committed atomically before
                # this separate, non-fatal housekeeping step; executescript's
                # implicit commit therefore has no pending transaction to split,
                # and it leaves no open cursor/statement lock behind.
                c.executescript("PRAGMA incremental_vacuum;")
            except Exception:
                # rows are already deleted; freed pages stay on the freelist
                # for reuse, so this only delays returning them to the OS
                log.warning("incremental_vacuum after buffer prune failed", exc_info=True)
        return n

    def _identity(self) -> tuple[str, str]:
        ident = Path(self.cfg.state_dir) / "identity.json"
        if ident.exists():
            d = json.loads(ident.read_text())
            return d["node_id"], d["node_token"]
        if not self.cfg.enrollment_token:
            raise RuntimeError("no stored identity and no enrollment token")
        cl = Client(self.cfg.cp_urls, None, ca=self.cfg.ca, cert=self.cfg.cert, key=self.cfg.key, retries=5)
        resp = cl.post("/v1/nodes/enroll", {"enrollment_token": self.cfg.enrollment_token,
                                            "labels": self.cfg.labels, "capabilities": self.cfg.capabilities,
                                            "resources": _resources(0), "version": self.cfg.version,
                                            "max_concurrency": self.cfg.max_concurrency})
        fd = os.open(ident, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"node_id": resp["node_id"], "node_token": resp["node_token"]}, f)
        return resp["node_id"], resp["node_token"]

    # ------------------------------------------------------------ loops
    def run(self) -> None:
        threads = [threading.Thread(target=self._heartbeat_loop, daemon=True),
                   threading.Thread(target=self._forward_loop, daemon=True)]
        # one lease long-poll per worker asking for all free slots (UAO-X10-007 part 2): N pollers per worker
        # were all woken by every readiness notification and raced for the same task
        threads.append(threading.Thread(target=self._exec_loop, daemon=True))
        for t in threads:
            t.start()
        self.stopped.wait()

    def start_background(self) -> "Worker":
        threading.Thread(target=self.run, daemon=True).start()
        return self

    def drain_and_stop(self, timeout: float = 60) -> None:
        self.draining.set()
        end = time.time() + timeout
        while time.time() < end and (self.running or self._inflight or self._pending()):
            self._forward_once()
            time.sleep(0.1)
        try:
            self.client.post("/v1/nodes/deregister")
        except Exception:
            pass  # CP unreachable at exit: the node is marked OFFLINE by heartbeat expiry instead
        self.stopped.set()

    def kill(self) -> None:
        """Simulate an abrupt crash (in-process): stop renewing/reporting, abandon running tasks."""
        self.crashed.set()
        self.stopped.set()
        self.draining.set()
        with self._lock:
            for ctx in self.running.values():
                ctx.cancelled.set()

    def _heartbeat_loop(self) -> None:
        while not self.stopped.is_set():
            try:
                r = self.client.post("/v1/nodes/heartbeat", {"resources": _resources(len(self.running))})
                self.cp_reachable = True
                if r.get("status") == "DRAINING":
                    self.draining.set()
                if r.get("status") == "DEREGISTERED":
                    self.stopped.set()
            except ConnectionError:
                self.cp_reachable = False
                self.stats["cp_unreachable"] += 1
            except HTTPError as e:
                if e.status == 401:
                    log.error("node credentials rejected; stopping")
                    self.stopped.set()
            self.stopped.wait(self.cfg.heartbeat_s)

    def _free_slots(self, timeout: float = 0.5) -> int:
        with self._slots:
            self._slots.wait_for(lambda: self._inflight < self.cfg.max_concurrency or self.stopped.is_set()
                                 or self.draining.is_set(), timeout=timeout)
            return max(0, self.cfg.max_concurrency - self._inflight)

    def _run_slot(self, task: dict) -> None:
        try:
            self._execute(task)
        finally:
            with self._slots:
                self._inflight -= 1
                self._slots.notify_all()

    def _exec_loop(self) -> None:
        """Lease dispatcher: long-polls for up to `free slots` tasks and runs each on its own thread."""
        while not self.stopped.is_set() and not self.draining.is_set():
            free = self._free_slots()
            if free <= 0:
                continue
            try:
                self.stats["lease_requests"] += 1
                resp = self.client.post("/v1/nodes/lease", {"wait_s": self.cfg.poll_wait_s, "max_tasks": free},
                                        timeout=self.cfg.poll_wait_s + 10)
                self.cp_reachable = True
            except ConnectionError:
                self.cp_reachable = False
                self.stopped.wait(0.5)
                continue
            except HTTPError as e:
                if e.status == 426:
                    log.error("control plane requires a newer worker version; draining")
                    self.draining.set()
                self.stopped.wait(1.0)
                continue
            for task in resp.get("tasks", []):  # the CP never returns more than max_tasks
                with self._slots:
                    self._inflight += 1
                threading.Thread(target=self._run_slot, args=(task,), daemon=True,
                                 name=f"task-{task['task_id']}").start()

    def _execute(self, task: dict) -> None:
        # Semantic union of #20 and #21: secret_provider makes ctx.secret() populate
        # ctx.revealed, artifact_cb is the upload path that (with put_artifact) refuses
        # any artifact carrying a revealed value. Dropping either line breaks one side.
        ctx = TaskContext(task, checkpoint_cb=self._checkpoint, secret_provider=self.secrets)
        ctx.artifact_cb = self._put_artifact
        with self._lock:
            self.running[task["task_id"]] = ctx
        renew_stop = threading.Event()
        renewer = threading.Thread(target=self._renew_loop, args=(ctx, renew_stop), daemon=True)
        renewer.start()
        parent = parse_traceparent(task.get("traceparent"))
        kind, payload = "complete", None
        try:
            with self.tracer.span(f"task {task['capability']}", parent, tenant_id=task["tenant_id"],
                                  task_id=task["task_id"], attempt=task["attempt"]):
                out = self.handlers[task["capability"]](ctx)
            payload = {"output": out}
            if ctx.cancelled.is_set():
                kind, payload = "fail", {"error": {"category": "canceled", "message": "canceled", "retryable": False}}
        except HandlerError as e:
            kind, payload = "fail", {"error": {"category": e.category, "message": str(e), "retryable": e.retryable}}
        except Exception as e:  # handler bug -> permanent failure, message redacted by the CP
            kind, payload = "fail", {"error": {"category": "permanent", "message": f"{type(e).__name__}: {e}",
                                               "retryable": False}}
        finally:
            renew_stop.set()
        if self.crashed.is_set():
            return
        if ctx.lease_lost.is_set():
            self.stats["stale_discarded"] += 1
        # Always scrub+normalize: no revealed secret value (in str/bytes/set/object form) may reach
        # the on-disk buffer or the control plane, and the payload must be strict-JSON for _buffer.
        payload, n = scrub(payload, ctx.revealed)
        self.stats["secret_values_scrubbed"] += n
        self._buffer(task["task_id"], task["lease_epoch"], kind, payload)
        self.stats["executed"] += 1
        with self._lock:
            self.running.pop(task["task_id"], None)
        self._forward_once()

    def _renew_loop(self, ctx: TaskContext, stop: threading.Event) -> None:
        interval = max(0.2, min(MAX_LEASE_RENEW_INTERVAL_S, float(ctx.task["timeout_s"]) / 3))
        while not stop.wait(interval):
            if self.crashed.is_set():
                return
            try:
                r = self.client.post(f"/v1/tasks/{ctx.task['task_id']}/renew", {"lease_epoch": ctx.task["lease_epoch"]})
                if r.get("cancel_requested"):
                    ctx.cancelled.set()
            except HTTPError as e:
                if e.status == 409:
                    ctx.lease_lost.set()
                    ctx.cancelled.set()
                    return
            except ConnectionError:
                # partitioned: keep working; the report is buffered and forwarded later
                pass

    def _put_artifact(self, ctx: TaskContext, name: str, data: bytes, media_type: str) -> dict:
        # Re-check here, before any request: TaskContext.put_artifact already refused revealed
        # values, but a handler reaching this callback directly must not bypass the guard.
        # Correction to the pre-merge note on this branch: the #20/#21 overlap was NOT merely
        # textual. On #21 alone nothing populated ctx.revealed, so this guard was inert until
        # #20's ctx.secret() (via secret_provider= in _execute) became its producer; resolving
        # _execute by keeping only one side would silently break secrets or artifacts. The
        # union is semantic and is covered by the real-secret integration test in
        # tests/distributed/test_artifacts.py.
        reject_revealed_artifact(data, getattr(ctx, "revealed", ()), name, media_type)
        q = urllib.parse.urlencode({"lease_epoch": ctx.task["lease_epoch"], "name": name, "media_type": media_type})
        try:
            out = self.client.request("POST", f"/v1/tasks/{ctx.task['task_id']}/artifacts?{q}", raw=data,
                                      headers={"X-UAO-SHA256": hashlib.sha256(data).hexdigest()})
        except ConnectionError as e:
            raise HandlerError(f"artifact upload failed: {e}", category="unavailable") from e
        except HTTPError as e:
            if e.status == 409:
                ctx.lease_lost.set()
            raise HandlerError(f"artifact rejected: {e.code}", category="transient" if e.status >= 500 else
                               "permanent", retryable=e.status >= 500) from e
        self.stats["artifacts_uploaded"] = self.stats.get("artifacts_uploaded", 0) + 1
        return out

    def _checkpoint(self, ctx: TaskContext, state: Any) -> None:
        state, n = scrub(state, ctx.revealed)  # same scrub+normalize as task output, before transport
        self.stats["secret_values_scrubbed"] += n
        try:
            self.client.post(f"/v1/tasks/{ctx.task['task_id']}/checkpoint",
                             {"lease_epoch": ctx.task["lease_epoch"], "state": state})
        except (ConnectionError, HTTPError):
            pass  # checkpoint is advisory; the lease/epoch protocol still guarantees correctness

    # ------------------------------------------------------------ store-and-forward
    def _buffer(self, task_id: str, epoch: int, kind: str, payload: Any) -> None:
        c = self._db()
        # Strict JSON only, no default=str: callers pass scrub()-normalized payloads, and anything
        # else must fail here rather than be stringified (with a possible secret inside) onto disk.
        c.execute("INSERT INTO reports(task_id, epoch, kind, payload, created_at) VALUES (?,?,?,?,?)",
                  (task_id, epoch, kind, json.dumps(payload, allow_nan=False), time.time()))
        c.close()
        if not self.cp_reachable:
            self.stats["buffered_while_offline"] += 1

    def _pending(self) -> int:
        c = self._db()
        n = c.execute("SELECT COUNT(*) FROM reports WHERE sent=0").fetchone()[0]
        c.close()
        return n

    def _forward_loop(self) -> None:
        while not self.stopped.is_set():
            self._forward_once()
            self._flush_spans()
            self.stopped.wait(self.cfg.forward_s)

    def _forward_once(self) -> None:
        if self.crashed.is_set():
            return
        c = self._db()
        try:
            rows = c.execute("SELECT id, task_id, epoch, kind, payload FROM reports WHERE sent=0 ORDER BY id LIMIT 100"
                             ).fetchall()
            sent_any = False
            for rid, task_id, epoch, kind, payload in rows:
                body = {"lease_epoch": epoch, **json.loads(payload)}
                try:
                    self.client.post(f"/v1/tasks/{task_id}/{kind}", body)
                    outcome = "accepted"
                    self.stats["reported"] += 1
                except HTTPError as e:
                    if e.status in (409, 404):
                        outcome = f"rejected:{e.code}"
                        self.stats["stale_discarded"] += 1
                    elif e.status == 503:
                        return
                    else:
                        outcome = f"error:{e.status}:{e.code}"
                except ConnectionError:
                    self.cp_reachable = False
                    return
                c.execute("UPDATE reports SET sent=1, outcome=? WHERE id=?", (outcome, rid))
                sent_any = True
                self.cp_reachable = True
            if sent_any:
                self._prune_sent(c)
        finally:
            c.close()

    def _flush_spans(self) -> None:
        spans = self.tracer.drain()
        if not spans:
            return
        try:
            self.client.post("/v1/spans", {"spans": spans})
        except Exception:
            pass  # spans are best-effort telemetry; never block task execution on tracing


def _resources(running: int) -> dict:
    res: dict[str, Any] = {"cpus": os.cpu_count(), "running": running, "pid": os.getpid()}
    try:
        res["load1"] = os.getloadavg()[0]
    except OSError:
        pass  # getloadavg unsupported on this platform: resource report is optional
    try:
        with open("/proc/meminfo") as f:
            info = dict(line.split(":", 1) for line in f)
        res["mem_available_kb"] = int(info["MemAvailable"].split()[0])
    except Exception:
        pass  # /proc/meminfo unavailable (non-Linux): resource report is optional
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="uao worker")
    ap.add_argument("--cp", required=True, help="comma separated control-plane URLs")
    ap.add_argument("--state-dir", required=True)
    ap.add_argument("--enroll-token-file")
    ap.add_argument("--capabilities", default="echo")
    ap.add_argument("--labels", default="", help="k=v,k=v (informational; pool/trust/site come from enrollment)")
    ap.add_argument("--concurrency", type=int, default=2)
    ap.add_argument("--version", default=__version__)
    ap.add_argument("--heartbeat", type=float, default=2.0)
    ap.add_argument("--poll-wait", type=float, default=2.0)
    ap.add_argument("--buffer-retention", type=int, default=1000,
                    help="acknowledged reports kept in buffer.db (0=none, negative=unbounded)")
    ap.add_argument("--ca")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--ready-file")
    ap.add_argument("--secrets-policy", help="worker-local secret policy JSON (ADR-0028); file and dir must be 0700/0600")
    ap.add_argument("--secrets-dir", help="directory for file secrets (default: the policy file directory)")
    a = ap.parse_args(argv)
    logging.basicConfig(level=os.environ.get("UAO_LOG_LEVEL", "WARNING"))
    labels = dict(kv.split("=", 1) for kv in a.labels.split(",") if "=" in kv)
    tok = Path(a.enroll_token_file).read_text().strip() if a.enroll_token_file else None
    w = Worker(WorkerConfig(cp_urls=a.cp.split(","), state_dir=a.state_dir, enrollment_token=tok,
                            capabilities=[c for c in a.capabilities.split(",") if c], labels=labels,
                            max_concurrency=a.concurrency, version=a.version, heartbeat_s=a.heartbeat,
                            poll_wait_s=a.poll_wait, buffer_retention=a.buffer_retention,
                            ca=a.ca, cert=a.cert, key=a.key,
                            secrets_policy=a.secrets_policy, secrets_dir=a.secrets_dir))
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=w.drain_and_stop, daemon=True).start())
    signal.signal(signal.SIGINT, lambda *_: w.kill())
    if a.ready_file:
        Path(a.ready_file).write_text(w.node_id)
    print(json.dumps({"node_id": w.node_id, "version": a.version}), flush=True)
    w.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
