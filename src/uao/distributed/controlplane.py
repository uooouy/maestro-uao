"""Control-plane replica process (B-6.A).

Run several replicas against the same PostgreSQL database; each serves the full
API, while orchestration decisions are partitioned by lease (see partitions.py).

    python -m uao.distributed.controlplane --db postgresql://... --port 8700 --member cp-1
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .. import __version__
from . import artifacts, audit, knowledge
from .auth import AuthError, Principal, authenticate, create_api_token, new_token_id, require, scope_tenant
from .db import ConflictError, Database, DatabaseUnavailable, loads
from .http import HTTPError, RAW_TYPE, Raw, Request, Router, make_server, serve_in_thread
from .migrations import migrate
from .outbox import Relay, create_subscription, replay_dead_letter
from .partitions import FencedError
from .service import Config, Service
from .tracing import Tracer, parse_traceparent

log = logging.getLogger("uao.cp")


class ControlPlane:
    def __init__(self, db: Database, *, member_id: str | None = None, config: Config | None = None,
                 host: str = "127.0.0.1", port: int = 0, tls: dict | None = None, tick_s: float = 0.25,
                 relay_poster: Any = None, extensions: list[Any] | None = None):
        self.db = db
        self.member_id = member_id or f"cp-{uuid.uuid4().hex[:8]}"
        self.cfg = config or Config()
        self.tick_s = tick_s
        self.router = Router()
        self.srv = make_server(host, port, self.router, on_error=self._map_error, tls=tls)
        self.port = self.srv.server_address[1]
        scheme = "https" if tls else "http"
        self.url = f"{scheme}://{host}:{self.port}"
        self.svc = Service(db, self.member_id, self.cfg, address=self.url, version=__version__)
        self.artifacts = (artifacts.ArtifactStore(self.cfg.artifact_dir, max_bytes=self.cfg.artifact_max_bytes)
                          if self.cfg.artifact_dir else None)
        kw = {"poster": relay_poster} if relay_poster else {}
        self.relay = Relay(db, self.svc.leases, allow_private=self.cfg.allow_private_webhooks,
                           base_backoff=self.cfg.outbox_backoff_s, **kw)
        self.tracer = Tracer(db, service=f"control-plane/{self.member_id}")
        self._stop = threading.Event()
        # Event-driven scheduler (UAO-X10-006): submit/complete wake the loop immediately;
        # tick_s remains the fallback cadence for retries/deadlines/recovery. Cross-replica
        # scheduler wakes use the dedicated uao_sched NOTIFY channel (wired in start()),
        # never uao_ready, so they cannot wake other replicas' lease polls.
        self._sched_wake = threading.Event()
        self.svc.scheduler_wake = self._sched_wake.set
        self._threads: list[threading.Thread] = []
        self.loop_errors = 0
        self.db_available = True
        self.listening = False  # PostgreSQL LISTEN for readiness from other replicas is connected
        self.listen_errors = 0
        self._routes()
        for ext in extensions or []:
            ext.install(self)

    # ------------------------------------------------------------ lifecycle
    def start(self) -> "ControlPlane":
        migrate(self.db, partitions=self.cfg.partitions)
        self._threads.append(serve_in_thread(self.srv))
        t = threading.Thread(target=self._loop, name="cp-loop", daemon=True)
        t.start()
        self._threads.append(t)
        if self.db.dialect == "postgresql":
            # cross-replica readiness: a task made READY on the replica owning its partition wakes lease
            # long-polls waiting on any replica (ADR-0024). Scheduler wakes (a workflow dirtied by
            # submit/complete on a non-owner replica) travel on their own channel so they wake only
            # the owner's scheduler, not every replica's lease polls. SQLite is single-replica,
            # local wakeups suffice.
            self.svc.ready_broadcast = self._pg_notify_ready
            self.svc.scheduler_broadcast = self._pg_notify_sched
            lt = threading.Thread(target=self._listen_loop, name="cp-listen", daemon=True)
            lt.start()
            self._threads.append(lt)
        return self

    def stop(self) -> None:
        self._stop.set()
        self._sched_wake.set()
        self.svc.notify_ready(broadcast=False)  # release waiting long-polls promptly
        self.srv.shutdown()
        self.srv.server_close()
        try:
            self.svc.leases.release_all()
        except Exception:
            pass  # best-effort on shutdown; leases expire by TTL anyway

    def _pg_notify(self, channel: str) -> None:
        with self.db.tx(lock=False) as c:
            c.execute("SELECT pg_notify(?, ?)", (channel, self.member_id))

    def _pg_notify_ready(self) -> None:
        self._pg_notify("uao_ready")

    def _pg_notify_sched(self) -> None:
        self._pg_notify("uao_sched")

    def _listen_loop(self) -> None:
        import psycopg
        while not self._stop.is_set():
            try:
                with psycopg.connect(self.db.dsn, autocommit=True,
                                     connect_timeout=int(self.db.connect_timeout)) as conn:
                    conn.execute("LISTEN uao_ready")
                    conn.execute("LISTEN uao_sched")
                    self.listening = True
                    while not self._stop.is_set():
                        for n in conn.notifies(timeout=1.0):
                            if n.payload == self.member_id:
                                continue  # our own broadcast; local wakeups already fired
                            if n.channel == "uao_ready":
                                # tasks may be claimable here; a workflow dirtied elsewhere
                                # may also be ours to advance, so wake the scheduler too.
                                # This is why _wakes needs no second, scheduler broadcast.
                                self.svc.notify_ready(broadcast=False)
                                self._sched_wake.set()
                            elif n.channel == "uao_sched":
                                # submit/complete elsewhere dirtied a workflow: wake only
                                # the scheduler. Nothing is claimable until a pass promotes
                                # it, so lease polls must not be woken (empty claim queries).
                                self._sched_wake.set()
            except Exception:  # connection lost: waiters fall back to lease_recheck_s until reconnected
                self.listen_errors += 1
            finally:
                self.listening = False
            self._stop.wait(1.0)

    def _loop(self) -> None:
        last_lease = 0.0
        last_full = 0.0  # monotonic start of the last full (tick-cadence) pass; 0 => first pass is full
        while not self._stop.is_set():
            # Clear before the pass: a wakeup landing during the pass stays set, so the
            # wait below returns at once and the next pass sees the newly dirtied workflow.
            self._sched_wake.clear()
            start = time.monotonic()
            # Heavy sweeps (lease recovery, node expiry, partition hooks, outbox relay)
            # run at tick cadence; event-driven wakes between ticks run a light pass
            # that only advances dirtied workflows (UAO-X10-006 CPU fix).
            full = start - last_full >= self.tick_s
            try:
                now = time.time()
                if now - last_lease >= min(1.0, self.cfg.partition_ttl / 4):
                    self.svc.leases.tick()
                    last_lease = now
                self.svc.scheduler_pass(light=not full)
                if full:
                    self.relay.pass_once()
                    last_full = start
                self.tracer.flush()
                self.db_available = True
            except DatabaseUnavailable:
                # Fail closed: without the store we take no decisions. Leases lapse and are re-acquired later.
                self.db_available = False
                self.svc.leases.held.clear()
                self.loop_errors += 1
                time.sleep(0.5)
            except FencedError:
                pass  # lost a partition between tick and loop: the next tick re-acquires
            except Exception:  # pragma: no cover - logged, loop continues
                self.loop_errors += 1
                log.exception("control loop error")
            # Wait for a wake, but no longer than the next full pass is due.
            timeout = self.tick_s if not last_full else max(0.0, self.tick_s - (time.monotonic() - last_full))
            if self._sched_wake.wait(timeout) and not self._stop.is_set():
                # Coalesce a burst: hold the next pass until scheduler_coalesce_s after
                # this pass started, so wakes landing in the window are advanced by one
                # light pass instead of one pass per event. Bounded added latency.
                delay = self.cfg.scheduler_coalesce_s - (time.monotonic() - start)
                if delay > 0:
                    self._stop.wait(delay)

    # ------------------------------------------------------------ plumbing
    def _map_error(self, e: Exception) -> tuple[int, dict]:
        if isinstance(e, AuthError):
            return e.status, {"error": e.code, "message": e.message}
        if isinstance(e, DatabaseUnavailable):
            self.db_available = False
            return 503, {"error": "state_store_unavailable", "message": "fail-closed: state store unavailable"}
        if isinstance(e, ConflictError):
            return 503, {"error": "conflict_retry", "message": "transaction conflict; retry"}
        if isinstance(e, FencedError):
            return 503, {"error": "not_owner", "message": "retry on another replica"}
        if isinstance(e, LookupError):
            return 404, {"error": "not_found", "message": "not found"}
        if isinstance(e, (ValueError, TypeError, KeyError)):
            return 400, {"error": "invalid_request", "message": str(e)[:300]}
        if isinstance(e, PermissionError):
            return 403, {"error": "forbidden", "message": str(e)[:300]}
        from ..core.types import UAOError
        if isinstance(e, UAOError):
            return 400, {"error": e.code or "rejected", "message": str(e)[:300]}
        log.exception("unhandled API error")
        return 500, {"error": "internal", "message": "internal error"}

    def principal(self, req: Request) -> Principal:
        return authenticate(self.db, req.headers.get("authorization"))

    def _traced(self, req: Request) -> str:
        ctx = parse_traceparent(req.headers.get("traceparent"))
        return ctx.traceparent if ctx else self.tracer.new_root().traceparent

    # ------------------------------------------------------------ routes
    def _routes(self) -> None:
        r = self.router.add
        svc = self.svc
        P = self.principal

        r("GET", "/healthz", lambda q: {"ok": True, "member": self.member_id})
        r("GET", "/readyz", self._ready)
        r("GET", "/metrics", self._metrics)
        r("GET", "/v1/whoami", lambda q: _pv(P(q)))
        r("GET", "/v1/cluster", lambda q: svc.cluster(P(q)))

        # admin
        r("POST", "/v1/admin/tokens", self._create_token)
        r("POST", "/v1/admin/enrollment-tokens", lambda q: (201, svc.create_enrollment_token(
            P(q), tenant=(q.body or {}).get("tenant_id"), pool=(q.body or {}).get("pool", "default"),
            labels=(q.body or {}).get("labels"), trust=(q.body or {}).get("trust", "standard"),
            ttl_s=float((q.body or {}).get("ttl_s", 3600)), max_uses=int((q.body or {}).get("max_uses", 1)))))
        r("POST", "/v1/admin/tenants/{tenant}/quotas", lambda q: svc.set_quotas(P(q), q.params["tenant"], q.body or {}))
        r("POST", "/v1/admin/nodes/{node_id}/drain", lambda q: svc.drain_node(P(q), q.params["node_id"]))

        # nodes (worker protocol)
        r("POST", "/v1/nodes/enroll", lambda q: (201, svc.enroll(q.body or {})))
        r("POST", "/v1/nodes/heartbeat", lambda q: svc.heartbeat(P(q), q.body or {}))
        r("POST", "/v1/nodes/lease", self._lease)
        r("POST", "/v1/nodes/deregister", lambda q: svc.deregister(P(q)))
        r("GET", "/v1/nodes", lambda q: svc.list_nodes(P(q), q.q("tenant_id")))
        r("POST", "/v1/tasks/{task_id}/renew", lambda q: svc.renew(P(q), q.params["task_id"], _epoch(q)))
        r("POST", "/v1/tasks/{task_id}/checkpoint",
          lambda q: svc.checkpoint(P(q), q.params["task_id"], _epoch(q), (q.body or {}).get("state")))
        r("POST", "/v1/tasks/{task_id}/complete",
          lambda q: svc.complete(P(q), q.params["task_id"], _epoch(q), (q.body or {}).get("output")))
        r("POST", "/v1/tasks/{task_id}/fail",
          lambda q: svc.fail(P(q), q.params["task_id"], _epoch(q), (q.body or {}).get("error") or {}))
        r("POST", "/v1/spans", self._spans)

        # workflows
        r("POST", "/v1/workflows", lambda q: (201, svc.submit(P(q), q.body or {}, trace_id=self._traced(q))))
        r("GET", "/v1/workflows", lambda q: svc.list_workflows(P(q), status=q.q("status"),
                                                               limit=int(q.q("limit", "100"))))
        r("GET", "/v1/workflows/{wid}", lambda q: svc.get_workflow(P(q), q.params["wid"]))
        for action in ("cancel", "pause", "resume"):
            r("POST", "/v1/workflows/{wid}/" + action,
              (lambda a: lambda q: svc.control(P(q), q.params["wid"], a, (q.body or {}).get("reason", "")))(action))
        r("GET", "/v1/tasks/{task_id}", lambda q: svc.get_task(P(q), q.params["task_id"]))
        r("POST", "/v1/tasks/{task_id}/reconcile", lambda q: svc.reconcile(
            P(q), q.params["task_id"], (q.body or {}).get("outcome", ""), (q.body or {}).get("note", ""),
            (q.body or {}).get("output")))
        r("GET", "/v1/traces/{trace_id}", self._trace)

        # approvals / audit / events / dlq
        r("GET", "/v1/approvals", lambda q: svc.list_approvals(P(q), q.q("status", "PENDING")))
        r("POST", "/v1/approvals/{aid}/decide", lambda q: svc.decide(
            P(q), q.params["aid"], (q.body or {}).get("decision", ""), command_hash=(q.body or {}).get("command_hash"),
            note=(q.body or {}).get("note", "")))
        r("GET", "/v1/audit", self._audit_list)
        r("GET", "/v1/audit/verify", self._audit_verify)
        r("GET", "/v1/events", self._events)
        r("POST", "/v1/subscriptions", lambda q: (201, create_subscription(
            self.db, P(q), url=(q.body or {}).get("url", ""), topics=(q.body or {}).get("topics") or ["*"],
            secret_ref=(q.body or {}).get("secret_ref"), allow_private=self.cfg.allow_private_webhooks)))
        r("POST", "/v1/knowledge", lambda q: (201, knowledge.put(
            self.db, P(q), kind=(q.body or {}).get("kind", ""), subject=(q.body or {}).get("subject", ""),
            content=(q.body or {}).get("content"), source=(q.body or {}).get("source", ""),
            trust=(q.body or {}).get("trust", "untrusted"), provenance=(q.body or {}).get("provenance"),
            valid_for_s=(q.body or {}).get("valid_for_s"), tenant_id=(q.body or {}).get("tenant_id"))))
        r("GET", "/v1/knowledge", lambda q: knowledge.query(
            self.db, P(q), subject=q.q("subject"), kind=q.q("kind"), min_trust=q.q("min_trust", "untrusted"),
            include_history=q.q("history") == "1", tenant_id=q.q("tenant_id")))
        r("GET", "/v1/dlq", lambda q: svc.dlq(P(q), q.q("status", "OPEN")))

        # artifacts (UAO-X04-001, ADR-0029): raw application/octet-stream uploads, attachment-only downloads
        r("POST", "/v1/artifacts", self._upload_artifact)
        r("POST", "/v1/tasks/{task_id}/artifacts", self._upload_task_artifact)
        r("GET", "/v1/artifacts", lambda q: artifacts.list_artifacts(
            self.db, P(q), workflow_id=q.q("workflow_id"), task_id=q.q("task_id"), tenant_id=q.q("tenant_id"),
            limit=int(q.q("limit", "100"))))
        r("GET", "/v1/artifacts/{artifact_id}", lambda q: artifacts.get(self.db, P(q), q.params["artifact_id"]))
        r("GET", "/v1/artifacts/{artifact_id}/content", self._artifact_content)
        r("POST", "/v1/dlq/{dl_id}/replay", lambda q: replay_dead_letter(self.db, P(q), int(q.params["dl_id"])))

        # admin web console: static assets only; every action goes through the API above (ADR-0013, ADR-0025)
        from ..ui import install as install_ui
        install_ui(self.router)

    def _ready(self, q: Request) -> Any:
        ok = self.db.ping()
        return (200 if ok else 503), {"ready": ok, "member": self.member_id, "held_partitions": len(self.svc.leases.held)}

    def _create_token(self, q: Request) -> Any:
        p = self.principal(q)
        b = q.body or {}
        tenant = b.get("tenant_id") or p.tenant_id
        require(p, "token.create", None if p.tenant_id == "*" else tenant)
        if tenant != p.tenant_id and not p.is_platform_admin:
            raise AuthError(403, "cross_tenant", "cross-tenant access denied")
        roles = list(b.get("roles") or [])
        mine = set(p.roles)
        if not p.is_platform_admin:
            # privilege escalation guard: a tenant admin cannot mint roles above its own scope
            if "platform_admin" in roles or not mine & {"tenant_admin"}:
                raise AuthError(403, "privilege_escalation", "cannot grant these roles")
        tid = new_token_id()
        tok = create_api_token(self.db, token_id=tid, tenant_id=tenant,
                               principal=str(b.get("principal") or "service"), roles=roles, attrs=b.get("attrs"),
                               ttl_s=b.get("ttl_s"))
        audit.record(self.db, actor=p.id, action="token.create", tenant_id=tenant, target=tid,
                     detail={"roles": roles, "principal": b.get("principal")})
        return 201, {"token": tok, "token_id": tid}

    def _require_raw_upload(self, q: Request) -> Principal:
        p = self.principal(q)  # authenticate first: 401 before 415
        if q.content_type != RAW_TYPE:
            raise HTTPError(415, "unsupported_media_type",
                            "artifact uploads require Content-Type: application/octet-stream")
        return p

    def _upload_artifact(self, q: Request) -> tuple[int, dict]:
        return 201, artifacts.upload(
            self.db, self.artifacts, self._require_raw_upload(q), q.raw, name=q.q("name", ""),
            media_type=q.q("media_type"), workflow_id=q.q("workflow_id"), tenant_id=q.q("tenant_id"),
            expected_sha=q.headers.get("x-uao-sha256"), quota=self.cfg.artifact_tenant_quota_bytes)

    def _upload_task_artifact(self, q: Request) -> tuple[int, dict]:
        return 201, artifacts.upload_for_task(
            self.db, self.svc, self.artifacts, self._require_raw_upload(q), q.params["task_id"],
            int(q.q("lease_epoch", "-1")), q.raw, name=q.q("name", ""), media_type=q.q("media_type"),
            expected_sha=q.headers.get("x-uao-sha256"), quota=self.cfg.artifact_tenant_quota_bytes)

    def _artifact_content(self, q: Request) -> Raw:
        data, headers = artifacts.content(self.db, self.artifacts, self.principal(q), q.params["artifact_id"])
        return Raw(data, "application/octet-stream", headers=headers)

    def _lease(self, q: Request) -> Any:
        p = self.principal(q)
        b = q.body or {}
        wait = max(0.0, min(30.0, float(b.get("wait_s", 0))))
        deadline = time.time() + wait
        while True:
            seen = self.svc.ready_seq()  # read before claiming so a notification in between is not lost
            tasks = self.svc.claim(p, max_tasks=max(1, min(64, int(b.get("max_tasks", 1)))))
            remaining = deadline - time.time()
            if tasks or remaining <= 0 or self._stop.is_set():
                return {"tasks": tasks}
            # sleep until tasks may have become claimable instead of re-querying every 50 ms (ADR-0024)
            self.svc.wait_ready(seen, min(self.cfg.lease_recheck_s, remaining))

    def _spans(self, q: Request) -> Any:
        p = self.principal(q)
        if not (p.can("node.self") or p.can("workflow.submit")):
            raise AuthError(403, "forbidden", "only nodes and submitters may report spans")
        spans = (q.body or {}).get("spans") or []
        self.tracer.ingest(spans[:500], tenant_id=p.tenant_id, service_hint=f"worker/{p.id}")
        return {"accepted": min(len(spans), 500)}

    def _trace(self, q: Request) -> Any:
        p = self.principal(q)
        require(p, "workflow.read")
        rows = self.db.query("SELECT * FROM spans WHERE trace_id=? ORDER BY start_at", (q.params["trace_id"],))
        rows = [r for r in rows if p.tenant_id == "*" or r["tenant_id"] in (p.tenant_id, None)]
        for r in rows:
            r["attrs"] = loads(r["attrs"], {})
        return {"trace_id": q.params["trace_id"], "spans": rows}

    def _audit_list(self, q: Request) -> Any:
        p = self.principal(q)
        require(p, "audit.read")
        limit = max(1, min(1000, int(q.q("limit", "200"))))
        after = int(q.q("after", "0"))
        if p.tenant_id == "*":
            rows = self.db.query(f"SELECT * FROM audit WHERE seq>? ORDER BY seq LIMIT {limit}", (after,))
        else:
            rows = self.db.query(f"SELECT * FROM audit WHERE seq>? AND tenant_id=? ORDER BY seq LIMIT {limit}",
                                 (after, p.tenant_id))
        for r in rows:
            r["detail"] = loads(r["detail"])
        return rows

    def _audit_verify(self, q: Request) -> Any:
        p = self.principal(q)
        require(p, "audit.verify")
        if p.tenant_id != "*":
            raise AuthError(403, "forbidden", "chain verification is platform scoped")
        return audit.verify(self.db)

    def _events(self, q: Request) -> Any:
        p = self.principal(q)
        require(p, "workflow.read")
        after = int(q.q("after", "0"))
        limit = max(1, min(1000, int(q.q("limit", "200"))))
        tenant = scope_tenant(p, q.q("tenant_id")) if p.tenant_id == "*" else p.tenant_id
        rows = self.db.query(f"SELECT id, payload FROM outbox WHERE tenant_id=? AND id>? ORDER BY id LIMIT {limit}",
                             (tenant, after))
        return {"events": [{"seq": r["id"], **json.loads(r["payload"])} for r in rows],
                "next": rows[-1]["id"] if rows else after}

    def _metrics(self, q: Request) -> Any:
        lines = []
        m = dict(self.svc.metrics)
        m["fenced_rejections"] = self.svc.leases.fenced_rejections
        m["held_partitions"] = len(self.svc.leases.held)
        m["loop_errors"] = self.loop_errors
        m["db_available"] = 1 if self.db_available else 0
        for k, v in self.relay.stats.items():
            m[f"outbox_{k}"] = v
        for k, v in sorted(m.items()):
            lines.append(f"# TYPE uao_cp_{k} {'gauge' if k in ('held_partitions', 'db_available') else 'counter'}")
            lines.append(f'uao_cp_{k}{{member="{self.member_id}"}} {v}')
        try:
            for row in self.db.query("SELECT status, COUNT(*) AS n FROM tasks GROUP BY status"):
                lines.append(f'uao_tasks{{status="{row["status"]}"}} {row["n"]}')
            for row in self.db.query("SELECT status, COUNT(*) AS n FROM nodes GROUP BY status"):
                lines.append(f'uao_nodes{{status="{row["status"]}"}} {row["n"]}')
        except DatabaseUnavailable:
            pass  # metrics stay available without DB-backed gauges (fail-closed elsewhere)
        return Raw(("\n".join(lines) + "\n").encode(), "text/plain; version=0.0.4")


def _pv(p: Principal) -> dict:
    return {"kind": p.kind, "id": p.id, "tenant_id": p.tenant_id, "roles": list(p.roles), "attrs": p.attrs,
            "permissions": sorted(p.permissions())}


def _epoch(q: Request) -> int:
    b = q.body or {}
    if "lease_epoch" not in b:
        raise HTTPError(400, "lease_epoch_required")
    return int(b["lease_epoch"])


def bootstrap_admin(db: Database, token_file: str | None = None, *, partitions: int = 16) -> str:
    """Create a platform admin token; write it to ``token_file`` (mode 0600)."""
    migrate(db, partitions=partitions)
    existing = db.query_one("SELECT COUNT(*) AS n FROM api_tokens WHERE tenant_id='*' AND revoked=0")
    tid = new_token_id()
    tok = create_api_token(db, token_id=tid, tenant_id="*", principal="bootstrap-admin", roles=["platform_admin"])
    audit.record(db, actor="bootstrap", action="token.bootstrap", tenant_id="*", target=tid,
                 detail={"existing_admin_tokens": existing["n"]})
    if token_file:
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(tok)
    return tok


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="uao control-plane")
    ap.add_argument("--db", default=os.environ.get("UAO_DB", "uao-state.db"))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8700)
    ap.add_argument("--member", default=os.environ.get("UAO_MEMBER_ID"))
    ap.add_argument("--partitions", type=int, default=16)
    ap.add_argument("--partition-ttl", type=float, default=5.0)
    ap.add_argument("--node-ttl", type=float, default=10.0)
    ap.add_argument("--min-worker-version", default="0.0.0")
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    ap.add_argument("--client-ca", help="require client certificates signed by this CA (mTLS)")
    ap.add_argument("--allow-private-webhooks", action="store_true")
    ap.add_argument("--bootstrap-token-file", help="create a platform admin token and write it here")
    ap.add_argument("--ready-file", help="write the bound URL to this file once serving")
    ap.add_argument("--ot-grant-key-file", default=os.environ.get("UAO_OT_GRANT_KEY_FILE"),
                    help="HMAC key shared with OT gateways; without it ot.write is refused (fail closed)")
    ap.add_argument("--artifact-dir", default=os.environ.get("UAO_ARTIFACT_DIR"),
                    help="directory for the content-addressed artifact store (created 0700; ADR-0029)")
    ap.add_argument("--ui", action="store_true", default=True)
    a = ap.parse_args(argv)
    logging.basicConfig(level=os.environ.get("UAO_LOG_LEVEL", "WARNING"))
    db = Database(a.db)
    if db.dialect == "sqlite":
        log.warning("SQLite state store: development/single-replica only. A frozen replica holding the SQLite "
                    "write lock stalls every replica; use PostgreSQL for distributed mode (ADR-0006).")
    if a.bootstrap_token_file:
        bootstrap_admin(db, a.bootstrap_token_file, partitions=a.partitions)
    tls = None
    if a.tls_cert:
        tls = {"cert": a.tls_cert, "key": a.tls_key, "client_ca": a.client_ca}
    cfg = Config(partitions=a.partitions, partition_ttl=a.partition_ttl, node_ttl=a.node_ttl,
                 min_worker_version=a.min_worker_version, allow_private_webhooks=a.allow_private_webhooks,
                 ot_grant_key=Path(a.ot_grant_key_file).read_bytes().strip() if a.ot_grant_key_file else None,
                 artifact_dir=a.artifact_dir)
    exts = []
    if a.ui:
        try:
            from ..ui import UIExtension
            exts.append(UIExtension())
        except ImportError:
            pass  # UI extension not installed: optional
    try:
        from ..enterprise.api import EnterpriseExtension
        exts.append(EnterpriseExtension())
    except ImportError:
        pass  # enterprise extension not installed: optional
    try:
        from ..planning.api import PlanningExtension
        exts.append(PlanningExtension())
    except ImportError:
        pass  # planning extension not installed: optional
    cp = ControlPlane(db, member_id=a.member, config=cfg, host=a.host, port=a.port, tls=tls, extensions=exts).start()
    if a.ready_file:
        Path(a.ready_file).write_text(cp.url)
    print(json.dumps({"member": cp.member_id, "url": cp.url}), flush=True)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    cp.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
