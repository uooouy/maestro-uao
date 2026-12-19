"""Control-plane service logic over the authoritative store (B-6.A, B-6.C, B-10).

Two kinds of writes exist:

* Worker-facing transitions (claim, renew, checkpoint, complete, fail) are
  compare-and-set updates guarded by ``lease_owner`` + ``lease_epoch``; any
  replica can serve them and a stale holder always gets ``409 stale_lease``.
* Orchestration decisions (dependency promotion, retries becoming due, lease
  expiry recovery, workflow completion, compensation/saga, deadlines) are taken
  only by the owner of the workflow's partition, inside a fenced transaction.

Delivery semantics are at-least-once; external side effects are protected by a
per-task idempotency key and the ``effects`` ledger. Exactly-once is NOT claimed.
"""
from __future__ import annotations

import functools
import hashlib
import threading
import time
import uuid
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable

from . import audit, grants, limits
from .auth import AuthError, Principal, require, scope_tenant
from .db import Cursor, Database, dumps, loads
from .partitions import FencedError, PartitionLeases
from .secrets import new_token, redact, token_hash

TERMINAL = {"SUCCEEDED", "FAILED", "CANCELED", "SKIPPED"}
WF_ACTIVE = ("RUNNING", "COMPENSATING")
MAX_TASKS_PER_WORKFLOW = 2000
MAX_PAYLOAD_BYTES = 256 * 1024


def _ver(v: str | None) -> tuple[int, ...]:
    out = []
    for part in (v or "0").split(".")[:3]:
        num = "".join(ch for ch in part if ch.isdigit())
        out.append(int(num or 0))
    while len(out) < 3:
        out.append(0)
    return tuple(out)


class ApiError(AuthError):
    pass


OT_CAPABILITIES = {"ot.read": "ot.read", "ot.write": "ot.request", "ot.stop": "ot.stop"}
RESERVED_PREFIXES = ("human.", "entity.", "cp.")  # executed by control-plane extensions, never by worker nodes
OT_DUAL_APPROVAL_ROLES = ["facility_owner", "safety_officer"]


@dataclass
class Config:
    partitions: int = 16
    partition_ttl: float = 5.0
    node_ttl: float = 10.0
    lease_grace: float = 1.0
    min_worker_version: str = "0.0.0"
    default_quotas: dict = field(default_factory=lambda: {"max_running_tasks": 10_000, "max_queued_tasks": 200_000,
                                                          "max_workflows_per_minute": 100_000})
    retry_base_s: float = 0.2
    retry_max_s: float = 30.0
    allow_private_webhooks: bool = False
    outbox_backoff_s: float = 0.5
    # HMAC key shared with OT gateways to sign dual-approval execution grants (ADR-0017). None => OT writes are
    # refused at submission (fail closed). Loaded from a file by the control plane; never logged.
    ot_grant_key: bytes | None = field(default=None, repr=False)
    ot_grant_ttl_s: float = 120.0
    # Long-polling lease requests sleep until notified that tasks may have become claimable (ADR-0024) and
    # re-check at least this often as a safety net (e.g. a lost PostgreSQL notification).
    lease_recheck_s: float = 0.5
    # Event-driven scheduler passes are coalesced to at most one per this interval
    # (UAO-X10-006): a burst of submit/complete wakes becomes one light pass that
    # advances every dirtied workflow, instead of one full pass per event. The
    # added latency is bounded by this value (5 ms, vs the 250 ms tick it replaces).
    scheduler_coalesce_s: float = 0.005


def _wakes(fn: Callable[..., Any]) -> Callable[..., Any]:
    """After a successful call, wake long-polling lease requests: the call may have made tasks claimable.

    Also wakes the local scheduler loop: the call may have dirtied a workflow
    (dependency promotion, workflow finish) that only ``scheduler_pass`` can
    advance. Exactly one broadcast leaves this process: the ``uao_ready``
    notification, whose listeners wake both their lease polls and their
    scheduler. Broadcasting a second, scheduler-only notification here would
    double the NOTIFY traffic for no extra information."""
    @functools.wraps(fn)
    def wrapper(self: "Service", *a: Any, **k: Any) -> Any:
        out = fn(self, *a, **k)
        self.notify_ready()
        self.wake_scheduler(broadcast=False)
        return out
    return wrapper


def _schedules(fn: Callable[..., Any]) -> Callable[..., Any]:
    """After a successful call, wake the scheduler loop without waking lease polls.

    ``submit``/``complete`` only dirty a workflow; nothing is claimable until
    ``scheduler_pass`` promotes it, and that pass then calls ``notify_ready``.
    Waking lease polls here would only buy empty claim queries, so the
    cross-replica wake travels on the separate ``uao_sched`` channel (see
    ``Service.scheduler_broadcast``), whose listeners wake only their
    scheduler, never their lease polls. Without this wake, promotion waits
    for the control-plane tick (UAO-X10-006: a fixed ~tick of orchestration
    overhead per dependency hand-off)."""
    @functools.wraps(fn)
    def wrapper(self: "Service", *a: Any, **k: Any) -> Any:
        out = fn(self, *a, **k)
        self.wake_scheduler()
        return out
    return wrapper


class Service:
    def __init__(self, db: Database, member_id: str, config: Config | None = None, *, address: str = "",
                 version: str = ""):
        self.db = db
        self.cfg = config or Config()
        self.member_id = member_id
        # Extension points (enterprise/OT/planning): prefix -> fn(c, svc, task_row) run inside a fenced tx.
        self.native_executors: dict[str, Callable[..., Any]] = {}
        self.native_validators: dict[str, Callable[..., Any]] = {}
        self.part_hooks: list[Callable[[int], Any]] = []
        # Readiness signal for long-polling lease requests (ADR-0024). ready_broadcast, when set by the control
        # plane, tells other replicas too (PostgreSQL NOTIFY); local waiters are always woken directly.
        self._ready_cond = threading.Condition()
        self._ready_seq = 0
        self.ready_broadcast: Callable[[], None] | None = None
        # Scheduler wakeup (UAO-X10-006): set by the control plane so a dirtied workflow is
        # advanced immediately instead of at the next tick. The tick remains the fallback
        # (retries, deadlines, lease recovery, a lost wakeup), so correctness never
        # depends on this callback firing. scheduler_broadcast is the cross-replica
        # counterpart (PostgreSQL NOTIFY on the dedicated uao_sched channel): the
        # partition owner may be another replica, and its listener wakes only its
        # scheduler -- deliberately not its lease polls, unlike ready_broadcast.
        self.scheduler_wake: Callable[[], None] | None = None
        self.scheduler_broadcast: Callable[[], None] | None = None
        self.leases = PartitionLeases(db, member_id, ttl=self.cfg.partition_ttl, address=address, version=version)
        self.fu = db.for_update()
        self.metrics: dict[str, float] = {"claims": 0, "completions": 0, "stale_reports": 0, "recovered_leases": 0,
                                          "early_recoveries": 0,
                                          "reconciliations": 0, "scheduler_passes": 0, "scheduler_light_passes": 0,
                                          "fenced_rejections": 0,
                                          "backpressure_rejections": 0, "budget_rejections": 0}

    # ------------------------------------------------------------------ helpers
    def part_of(self, workflow_id: str) -> int:
        return zlib.crc32(workflow_id.encode()) % self.cfg.partitions

    def _event(self, c: Cursor, tenant: str, part: int, topic: str, subject: str, data: dict,
               trace_id: str | None = None) -> None:
        eid = str(uuid.uuid4())
        payload = {"specversion": "1.0", "id": eid, "source": "uao/control-plane", "type": f"uao.{topic}",
                   "subject": subject, "time": time.time(), "tenant": tenant, "data": redact(data),
                   "traceparent": trace_id}
        c.execute("INSERT INTO outbox(tenant_id, part, topic, subject, payload, created_at, event_id, trace_id, next_at)"
                  " VALUES (?,?,?,?,?,?,?,?,?)",
                  (tenant, part, topic, subject, dumps(payload), time.time(), eid, trace_id, 0))

    def _audit(self, c: Cursor, actor: str, action: str, tenant: str | None, target: str | None, detail: Any = None):
        audit.append(c, actor=actor, action=action, tenant_id=tenant, target=target, detail=detail, for_update=self.fu)

    def _quotas(self, c: Cursor, tenant: str) -> dict:
        row = c.execute("SELECT quotas FROM tenants WHERE tenant_id=?", (tenant,)).one()
        q = dict(self.cfg.default_quotas)
        if row:
            q.update(loads(row["quotas"], {}))
        return q

    # ------------------------------------------------------------------ tenants / tokens
    def set_quotas(self, p: Principal, tenant: str, quotas: dict) -> dict:
        require(p, "tenant.write")
        allowed = {"max_running_tasks", "max_queued_tasks", "max_workflows_per_minute", "max_cost_per_day",
                   "max_running_per_capability"}
        bad = set(quotas) - allowed
        if bad:
            raise ApiError(400, "invalid_quota", f"unknown quota keys {sorted(bad)}")
        with self.db.tx(lock=True) as c:
            if c.execute("UPDATE tenants SET quotas=? WHERE tenant_id=?", (dumps(quotas), tenant)).rowcount == 0:
                c.execute("INSERT INTO tenants(tenant_id, name, quotas, created_at) VALUES (?,?,?,?)",
                          (tenant, tenant, dumps(quotas), time.time()))
            self._audit(c, p.id, "tenant.quotas", tenant, tenant, quotas)
        return {"tenant_id": tenant, "quotas": quotas}

    def create_enrollment_token(self, p: Principal, *, tenant: str | None, pool: str, labels: dict | None = None,
                                trust: str = "standard", ttl_s: float = 3600, max_uses: int = 1) -> dict:
        tenant_id = scope_tenant(p, tenant) if not (p.is_platform_admin and tenant == "*") else "*"
        require(p, "enrollment.create")
        if trust not in ("untrusted", "standard", "trusted", "ot"):
            raise ApiError(400, "invalid_trust", "trust must be untrusted|standard|trusted|ot")
        tok = new_token("uaoe")
        tid = "enr_" + uuid.uuid4().hex[:12]
        now = time.time()
        with self.db.tx(lock=True) as c:
            c.execute("INSERT INTO enrollment_tokens(token_hash, token_id, tenant_id, pool, labels, trust, created_by,"
                      " created_at, expires_at, max_uses) VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (token_hash(tok), tid, tenant_id, pool, dumps(labels or {}), trust, p.id, now, now + ttl_s,
                       max_uses))
            self._audit(c, p.id, "enrollment.create", tenant_id, tid, {"pool": pool, "trust": trust,
                                                                       "max_uses": max_uses})
        return {"token": tok, "token_id": tid, "expires_at": now + ttl_s}

    # ------------------------------------------------------------------ nodes
    def enroll(self, body: dict) -> dict:
        tok = body.get("enrollment_token") or ""
        version = str(body.get("version") or "0")
        if _ver(version) < _ver(self.cfg.min_worker_version):
            raise ApiError(426, "worker_too_old", f"worker version {version} < {self.cfg.min_worker_version}")
        now = time.time()
        with self.db.tx(lock=True) as c:
            e = c.execute("SELECT * FROM enrollment_tokens WHERE token_hash=?" + self.fu, (token_hash(tok),)).one()
            if e is None or e["expires_at"] < now or e["uses"] >= e["max_uses"]:
                raise ApiError(401, "enrollment_denied", "invalid or exhausted enrollment token")
            c.execute("UPDATE enrollment_tokens SET uses=uses+1 WHERE token_hash=?", (e["token_hash"],))
            node_id = "node_" + uuid.uuid4().hex[:16]
            node_token = new_token("uaon")
            # Labels from the enrollment token are authoritative; self-reported labels cannot widen trust/pool/site.
            # Self-reported labels are informational only (kept under "reported"), never used for placement.
            labels = dict(loads(e["labels"], {}))
            reported = {str(k): str(v)[:200] for k, v in dict(body.get("labels") or {}).items()}
            if reported:
                labels["reported"] = reported
            labels["pool"] = e["pool"]
            labels["trust"] = e["trust"]
            caps = sorted(set(map(str, body.get("capabilities") or [])))
            bad = [cap for cap in caps if cap.startswith(RESERVED_PREFIXES)]
            if bad:
                raise ApiError(400, "reserved_capability", f"capabilities {bad} are executed by the control plane")
            if any(cap.startswith("ot.") for cap in caps) and e["trust"] != "ot":
                raise ApiError(403, "ot_trust_required", "OT capabilities require an enrollment with trust=ot")
            c.execute("INSERT INTO nodes(node_id, tenant_id, token_hash, pool, labels, capabilities, resources, version,"
                      " status, max_concurrency, registered_at, last_heartbeat, enrolled_with) VALUES"
                      " (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (node_id, e["tenant_id"], token_hash(node_token), e["pool"], dumps(labels), dumps(caps),
                       dumps(body.get("resources") or {}), version, "ACTIVE",
                       max(1, min(256, int(body.get("max_concurrency") or 1))), now, now, e["token_id"]))
            self._audit(c, "node:" + node_id, "node.enrolled", e["tenant_id"], node_id,
                        {"pool": e["pool"], "labels": labels, "capabilities": caps, "version": version,
                         "enrollment": e["token_id"]})
            self._event(c, e["tenant_id"], 0, "node.enrolled", node_id, {"pool": e["pool"]})
        return {"node_id": node_id, "node_token": node_token, "labels": labels}

    def _node(self, c: Cursor, p: Principal) -> dict:
        if p.kind != "node":
            raise ApiError(403, "forbidden", "node credentials required")
        n = c.execute("SELECT * FROM nodes WHERE node_id=?", (p.id,)).one()
        if n is None:
            raise ApiError(401, "unauthenticated", "unknown node")
        return n

    def heartbeat(self, p: Principal, body: dict) -> dict:
        now = time.time()
        with self.db.tx() as c:
            self._node(c, p)
            # Status is changed atomically in the UPDATE (never read-modify-write): a concurrent drain must not be
            # overwritten by a heartbeat that read the old status (lost update found by CI on PostgreSQL).
            c.execute("UPDATE nodes SET last_heartbeat=?, resources=?,"
                      " status=CASE WHEN status='OFFLINE' THEN 'ACTIVE' ELSE status END WHERE node_id=?",
                      (now, dumps(body.get("resources") or {}), p.id))
            status = c.execute("SELECT status FROM nodes WHERE node_id=?", (p.id,)).scalar()
        return {"status": status, "server_time": now, "min_worker_version": self.cfg.min_worker_version}

    def drain_node(self, p: Principal, node_id: str) -> dict:
        require(p, "node.drain")
        with self.db.tx(lock=True) as c:
            n = c.execute("SELECT * FROM nodes WHERE node_id=?", (node_id,)).one()
            if n is None:
                raise ApiError(404, "not_found", "not found")
            require(p, "node.drain", n["tenant_id"] if n["tenant_id"] != "*" else None)
            c.execute("UPDATE nodes SET status='DRAINING' WHERE node_id=? AND status IN ('ACTIVE','OFFLINE')",
                      (node_id,))
            self._audit(c, p.id, "node.drain", n["tenant_id"], node_id)
        return {"node_id": node_id, "status": "DRAINING"}

    def deregister(self, p: Principal) -> dict:
        with self.db.tx(lock=True) as c:
            n = self._node(c, p)
            running = c.execute("SELECT COUNT(*) FROM tasks WHERE lease_owner=? AND status='RUNNING'",
                                (p.id,)).scalar()
            c.execute("UPDATE nodes SET status='DEREGISTERED' WHERE node_id=?", (p.id,))
            self._audit(c, "node:" + p.id, "node.deregistered", n["tenant_id"], p.id, {"running": running})
        return {"node_id": p.id, "status": "DEREGISTERED", "running_at_exit": running}

    def list_nodes(self, p: Principal, tenant: str | None = None) -> list[dict]:
        require(p, "node.read")
        if p.tenant_id == "*":
            rows = self.db.query("SELECT * FROM nodes ORDER BY registered_at") if not tenant else \
                self.db.query("SELECT * FROM nodes WHERE tenant_id=? ORDER BY registered_at", (tenant,))
        else:
            rows = self.db.query("SELECT * FROM nodes WHERE tenant_id IN (?, '*') ORDER BY registered_at",
                                 (p.tenant_id,))
        out = []
        for r in rows:
            r = dict(r)
            r.pop("token_hash", None)
            for k in ("labels", "capabilities", "resources"):
                r[k] = loads(r[k], {})
            r["running"] = self.db.query_one("SELECT COUNT(*) AS n FROM tasks WHERE lease_owner=? AND status='RUNNING'",
                                             (r["node_id"],))["n"]
            out.append(r)
        return out

    # ------------------------------------------------------------------ workflows
    @_schedules
    def submit(self, p: Principal, spec: dict, *, trace_id: str | None = None) -> dict:
        tenant = scope_tenant(p, spec.get("tenant_id"))
        require(p, "workflow.submit", tenant)
        tasks = spec.get("tasks") or []
        if not tasks or len(tasks) > MAX_TASKS_PER_WORKFLOW:
            raise ApiError(400, "invalid_workflow", f"workflow needs 1..{MAX_TASKS_PER_WORKFLOW} tasks")
        if len(dumps(spec)) > MAX_PAYLOAD_BYTES:
            raise ApiError(413, "payload_too_large", "workflow spec too large")
        names = [t.get("name") for t in tasks]
        if any(not isinstance(n, str) or not n for n in names) or len(set(names)) != len(names):
            raise ApiError(400, "invalid_workflow", "task names must be unique non-empty strings")
        for t in tasks:
            if not isinstance(t.get("capability"), str) or not t["capability"]:
                raise ApiError(400, "invalid_workflow", f"task {t.get('name')} lacks capability")
            for d in t.get("deps") or []:
                if d not in names:
                    raise ApiError(400, "invalid_workflow", f"task {t['name']} depends on unknown {d}")
            site = (t.get("constraints") or {}).get("site")
            if site is not None:
                require(p, "workflow.submit", tenant, site=site)
            for ref in _refs(t.get("input")):
                if ref.split(".")[0] not in (t.get("deps") or []):
                    raise ApiError(400, "invalid_workflow", f"task {t['name']}: $ref {ref} must name a dependency")
        _check_acyclic(tasks)
        policies = {t["name"]: self._task_policy(p, tenant, t) for t in tasks}
        for t in tasks:
            # Inline secrets are rejected (not silently redacted): handlers would otherwise run with corrupted
            # input. Callers pass references (keys ending in "_ref") resolved by the worker's secret provider.
            if redact(t.get("input")) != t.get("input"):
                raise ApiError(422, "inline_secret_rejected",
                               f"task {t['name']} input contains a secret; pass a *_ref secret reference instead")
        request_key = spec.get("request_key")
        now = time.time()
        wid = "wf_" + uuid.uuid4().hex
        part = self.part_of(wid)
        deadline = now + float(spec["deadline_s"]) if spec.get("deadline_s") else None
        with self.db.tx(lock=True) as c:
            if request_key:
                ex = c.execute("SELECT workflow_id FROM workflows WHERE tenant_id=? AND request_key=?",
                               (tenant, request_key)).one()
                if ex:
                    return {"workflow_id": ex["workflow_id"], "deduplicated": True}
            q = self._quotas(c, tenant)
            queued = c.execute("SELECT COUNT(*) FROM tasks WHERE tenant_id=? AND status NOT IN"
                               " ('SUCCEEDED','FAILED','CANCELED','SKIPPED')", (tenant,)).scalar() or 0
            if queued + len(tasks) > int(q["max_queued_tasks"]):
                self.metrics["backpressure_rejections"] += 1
                raise ApiError(429, "backpressure", f"tenant queue full ({queued}/{q['max_queued_tasks']})")
            cost = sum(float(t.get("cost") or 0) for t in tasks)
            if cost:
                try:
                    limits.charge(c, tenant, "cost", cost, q.get("max_cost_per_day"))
                except limits.LimitExceeded as e:
                    self.metrics["budget_rejections"] += 1
                    raise ApiError(429, "budget_exceeded", str(e))
            minute = c.execute("SELECT COUNT(*) FROM workflows WHERE tenant_id=? AND created_at>=?",
                               (tenant, now - 60)).scalar() or 0
            if minute >= int(q["max_workflows_per_minute"]):
                self.metrics["backpressure_rejections"] += 1
                raise ApiError(429, "rate_limited", "workflow submission rate exceeded")
            c.execute("INSERT INTO workflows(workflow_id, tenant_id, part, name, status, spec, created_by, created_at,"
                      " updated_at, deadline, priority, request_key, trace_id, dirty, next_check) VALUES"
                      " (?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)",
                      (wid, tenant, part, spec.get("name") or "workflow", "RUNNING", dumps(redact(spec)), p.id, now,
                       now, deadline, int(spec.get("priority") or 0), request_key, trace_id, deadline or 0))
            for t in tasks:
                tid = "t_" + uuid.uuid4().hex
                idem = t.get("idempotency_key") or hashlib.sha256(f"{tenant}:{wid}:{t['name']}".encode()).hexdigest()
                c.execute("INSERT INTO tasks(task_id, workflow_id, tenant_id, part, name, capability, status, deps, input,"
                          " constraints, idempotent, idem_key, max_attempts, priority, timeout_s, compensation, fallback,"
                          " requires_approval, created_at, updated_at, kind) VALUES"
                          " (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (tid, wid, tenant, part, t["name"], t["capability"], "PENDING", dumps(t.get("deps") or []),
                           dumps(t.get("input")), dumps(t.get("constraints") or {}),
                           1 if t.get("idempotent", True) else 0, idem, int(t.get("max_attempts") or 3),
                           int(t.get("priority", spec.get("priority") or 0)), float(t.get("timeout_s") or 60),
                           dumps(t.get("compensation")) if t.get("compensation") else None,
                           dumps(t.get("fallback")) if t.get("fallback") else None,
                           1 if t.get("requires_approval") else 0, now, now, "normal"))
                pol = policies[t["name"]]
                if pol:
                    c.execute("INSERT INTO task_policies(task_id, tenant_id, approval, executor, created_at)"
                              " VALUES (?,?,?,?,?)", (tid, tenant, dumps(pol.get("approval")) if pol.get("approval")
                                                      else None, pol.get("executor"), now))
            self._audit(c, p.id, "workflow.submit", tenant, wid, {"name": spec.get("name"), "tasks": len(tasks)})
            self._event(c, tenant, part, "workflow.submitted", wid, {"name": spec.get("name")}, trace_id)
        return {"workflow_id": wid, "partition": part, "deduplicated": False}

    def _task_policy(self, p: Principal, tenant: str, t: dict) -> dict:
        """Server-side, non-bypassable task policy (B-8, ADR-0017). Mutates ``t`` to the enforced form."""
        cap = t["capability"]
        if t.get("constraints") is None:
            t["constraints"] = {}
        cons = t["constraints"] if isinstance(t["constraints"], dict) else None
        if cons is None:
            raise ApiError(400, "invalid_workflow", f"task {t['name']} constraints must be an object")
        pol: dict = {}
        # Fallback/compensation capabilities run without the primary task's approval: they may never be OT
        # writes, and only ot.stop (a move to the safe state) or a validated control-plane step is allowed.
        for kind in ("fallback", "compensation"):
            alt = t.get(kind)
            if not alt:
                continue
            acap = str(alt.get("capability") or "") if isinstance(alt, dict) else ""
            if not acap:
                raise ApiError(400, "invalid_workflow", f"task {t['name']}: {kind} needs a capability")
            if acap.startswith("ot.") and (kind == "fallback" or acap != "ot.stop"):
                raise ApiError(400, "ot_not_allowed", f"task {t['name']}: {kind} may not use {acap}")
            if acap == "ot.stop" and not p.can("ot.stop"):
                raise ApiError(403, "forbidden", "missing permission ot.stop")
            if acap.startswith(RESERVED_PREFIXES):
                prefix = acap.split(".", 1)[0] + "."
                if kind == "fallback" or prefix not in self.native_executors:
                    raise ApiError(400, "invalid_workflow", f"task {t['name']}: {kind} may not use {acap}")
                self.native_validators.get(prefix, lambda *_: None)(
                    p, tenant, {"name": f"{t['name']}:{kind}", "capability": acap, "input": alt.get("input") or {}})
        user_appr = t.get("approval")
        if user_appr is not None:
            if not isinstance(user_appr, dict) or not all(isinstance(r, str) for r in user_appr.get("roles") or []):
                raise ApiError(400, "invalid_workflow", f"task {t['name']}: approval must be {{roles:[..], count}}")
            pol["approval"] = {"roles": list(user_appr.get("roles") or ["approver"]),
                               "count": max(1, int(user_appr.get("count") or 1)),
                               "distinct_roles": bool(user_appr.get("distinct_roles"))}
            t["requires_approval"] = True
        if cap.startswith("ot."):
            perm = OT_CAPABILITIES.get(cap)
            if perm is None:
                raise ApiError(400, "unknown_ot_capability", f"{cap} is not an OT capability ({sorted(OT_CAPABILITIES)})")
            site = cons.get("site")
            if not site:
                raise ApiError(400, "ot_site_required", f"task {t['name']}: OT tasks must name constraints.site")
            if not p.can(perm):
                raise ApiError(403, "forbidden", f"missing permission {perm} for {cap}")
            require(p, "workflow.submit", tenant, site=site)
            cons["min_trust"] = "ot"
            cons.setdefault("pool", "ot")
            if cap == "ot.write":
                if not self.cfg.ot_grant_key:
                    raise ApiError(409, "ot_writes_disabled", "no OT grant key configured on the control plane")
                # Dual approval by two different people holding facility_owner AND safety_officer for this
                # site; platform admins cannot substitute (strict_roles). Physical writes are never retried.
                pol["approval"] = {"roles": list(OT_DUAL_APPROVAL_ROLES), "distinct_roles": True,
                                   "strict_roles": True, "site": site}
                t["requires_approval"] = True
                t["max_attempts"] = 1
                t["idempotent"] = False
                t.pop("fallback", None)
        elif cap.startswith(RESERVED_PREFIXES):
            prefix = cap.split(".", 1)[0] + "."
            if prefix not in self.native_executors:
                raise ApiError(400, "no_executor", f"no control-plane executor installed for {prefix}*")
            pol["executor"] = prefix
            self.native_validators.get(prefix, lambda *_: None)(p, tenant, t)
        return pol

    def get_workflow(self, p: Principal, wid: str) -> dict:
        w = self.db.query_one("SELECT * FROM workflows WHERE workflow_id=?", (wid,))
        if w is None:
            raise ApiError(404, "not_found", "not found")
        require(p, "workflow.read", w["tenant_id"])
        w = dict(w)
        w["spec"] = loads(w["spec"], {})
        w["result"] = loads(w["result"])
        w["tasks"] = [self._task_view(t) for t in
                      self.db.query("SELECT * FROM tasks WHERE workflow_id=? ORDER BY created_at, name", (wid,))]
        return w

    def list_workflows(self, p: Principal, *, status: str | None = None, limit: int = 100) -> list[dict]:
        require(p, "workflow.read")
        limit = max(1, min(1000, limit))
        sql = "SELECT workflow_id, tenant_id, name, status, created_at, updated_at, priority, reason FROM workflows"
        args: list = []
        conds = []
        if p.tenant_id != "*":
            conds.append("tenant_id=?")
            args.append(p.tenant_id)
        if status:
            conds.append("status=?")
            args.append(status)
        if conds:
            sql += " WHERE " + " AND ".join(conds)
        sql += f" ORDER BY created_at DESC LIMIT {limit}"
        return self.db.query(sql, args)

    @staticmethod
    def _task_view(t: dict) -> dict:
        t = dict(t)
        for k, d in (("deps", []), ("input", None), ("output", None), ("constraints", {}), ("compensation", None),
                     ("fallback", None), ("checkpoint", None)):
            t[k] = loads(t[k], d)
        return t

    def get_task(self, p: Principal, task_id: str) -> dict:
        t = self.db.query_one("SELECT * FROM tasks WHERE task_id=?", (task_id,))
        if t is None:
            raise ApiError(404, "not_found", "not found")
        require(p, "task.read", t["tenant_id"])
        v = self._task_view(t)
        v["attempt_log"] = self.db.query("SELECT attempt, node_id, lease_epoch, started_at, finished_at, status, error"
                                         " FROM attempts WHERE task_id=? ORDER BY id", (task_id,))
        return v

    @_wakes
    def control(self, p: Principal, wid: str, action: str, reason: str = "") -> dict:
        with self.db.tx(lock=True) as c:
            w = c.execute("SELECT * FROM workflows WHERE workflow_id=?" + self.fu, (wid,)).one()
            if w is None:
                raise ApiError(404, "not_found", "not found")
            require(p, "workflow.control", w["tenant_id"])
            st = w["status"]
            now = time.time()
            if action == "pause":
                if st != "RUNNING":
                    raise ApiError(409, "invalid_state", f"cannot pause {st}")
                new = "PAUSED"
            elif action == "resume":
                if st != "PAUSED":
                    raise ApiError(409, "invalid_state", f"cannot resume {st}")
                new = "RUNNING"
            elif action == "cancel":
                if st in TERMINAL:
                    raise ApiError(409, "invalid_state", f"already {st}")
                new = "CANCELED"
                c.execute("UPDATE tasks SET status='CANCELED', reason=?, updated_at=? WHERE workflow_id=? AND status IN"
                          " ('PENDING','READY','RETRY_SCHEDULED','WAITING_APPROVAL','WAITING_HUMAN')", ("workflow canceled", now, wid))
                c.execute("UPDATE tasks SET cancel_requested=1, updated_at=? WHERE workflow_id=? AND status='RUNNING'",
                          (now, wid))
                c.execute("UPDATE approvals SET status='CANCELED' WHERE subject_type='task' AND status='PENDING' AND"
                          " subject_id IN (SELECT task_id FROM tasks WHERE workflow_id=?)", (wid,))
            else:
                raise ApiError(400, "invalid_action", action)
            c.execute("UPDATE workflows SET status=?, reason=?, updated_at=?, dirty=1, version=version+1"
                      " WHERE workflow_id=?", (new, reason or action, now, wid))
            self._audit(c, p.id, f"workflow.{action}", w["tenant_id"], wid, {"reason": reason})
            self._event(c, w["tenant_id"], w["part"], f"workflow.{new.lower()}", wid, {"reason": reason})
        return {"workflow_id": wid, "status": new}

    # ------------------------------------------------------------------ worker task protocol
    def ready_seq(self) -> int:
        with self._ready_cond:
            return self._ready_seq

    def notify_ready(self, *, broadcast: bool = True) -> None:
        """Tasks may have become claimable: wake local long-polls and, if configured, other replicas."""
        with self._ready_cond:
            self._ready_seq += 1
            self._ready_cond.notify_all()
        self.metrics["ready_notifications"] = self.metrics.get("ready_notifications", 0) + 1
        if broadcast and self.ready_broadcast is not None:
            try:
                self.ready_broadcast()
            except Exception:  # best effort: other replicas still re-check every lease_recheck_s
                self.metrics["ready_broadcast_errors"] = self.metrics.get("ready_broadcast_errors", 0) + 1

    def wake_scheduler(self, *, broadcast: bool = True) -> None:
        """Ask the control plane to run ``scheduler_pass`` now (best effort; tick is the fallback).

        ``broadcast`` additionally notifies other replicas on the scheduler-only
        channel, for when the dirtied workflow's partition owner is elsewhere.
        Callers that already broadcast readiness (``_wakes``) pass False: that
        notification wakes remote schedulers too, so a second one is waste."""
        if self.scheduler_wake is not None:
            try:
                self.scheduler_wake()
            except Exception:  # a lost wakeup only costs one tick of latency
                self.metrics["scheduler_wake_errors"] = self.metrics.get("scheduler_wake_errors", 0) + 1
        if broadcast and self.scheduler_broadcast is not None:
            try:
                self.scheduler_broadcast()
            except Exception:  # best effort: the owner's tick is the fallback
                self.metrics["scheduler_broadcast_errors"] = \
                    self.metrics.get("scheduler_broadcast_errors", 0) + 1

    def wait_ready(self, seen: int, timeout: float) -> int:
        """Block until notify_ready() is called after `seen` was read, or `timeout` elapses."""
        with self._ready_cond:
            self._ready_cond.wait_for(lambda: self._ready_seq != seen, timeout=max(0.0, timeout))
            return self._ready_seq

    def claim(self, p: Principal, *, max_tasks: int = 1) -> list[dict]:
        now = time.time()
        with self.db.tx() as c:
            n = self._node(c, p)
        if n["status"] != "ACTIVE":
            return []
        if _ver(n["version"]) < _ver(self.cfg.min_worker_version):
            raise ApiError(426, "worker_too_old", "upgrade required")
        caps = loads(n["capabilities"], [])
        labels = loads(n["labels"], {})
        if not caps:
            return []
        out: list[dict] = []
        with self.db.tx(lock=True) as c:
            running = c.execute("SELECT COUNT(*) FROM tasks WHERE lease_owner=? AND status='RUNNING'",
                                (p.id,)).scalar() or 0
            room = min(max_tasks, int(n["max_concurrency"]) - int(running))
            if room <= 0:
                return []
            marks = ",".join("?" * len(caps))
            tenant_clause = "" if n["tenant_id"] == "*" else " AND t.tenant_id=?"
            args: list = list(caps) + ([] if n["tenant_id"] == "*" else [n["tenant_id"]])
            skip = " FOR UPDATE OF t SKIP LOCKED" if self.db.dialect == "postgresql" else ""
            cands = c.execute(
                "SELECT t.task_id, t.tenant_id, t.constraints, t.lease_epoch, t.kind, w.status AS wstatus FROM tasks t"
                " JOIN workflows w ON w.workflow_id=t.workflow_id WHERE t.status='READY' AND t.capability IN"
                f" ({marks}){tenant_clause} AND w.status IN ('RUNNING','COMPENSATING')"
                f" ORDER BY t.priority DESC, t.created_at LIMIT 64{skip}", args).all()
            if self.db.dialect == "postgresql":
                # Serialize quota checks per tenant: the RUNNING counts below are plain
                # SELECTs, so two concurrent claims could both observe cap_running below
                # max_running_per_capability and overshoot it (peak == 2 at limit 1,
                # UAO-X10-008). SQLite needs no lock: BEGIN IMMEDIATE already serializes.
                # Sorted tenant order keeps multi-tenant claims deadlock-free.
                for ten in sorted({cand["tenant_id"] for cand in cands}):
                    c.execute("SELECT pg_advisory_xact_lock(hashtext(?))", (f"uao-claim:{ten}",))
            running_by_tenant: dict[str, int] = {}
            for cand in cands:
                if len(out) >= room:
                    break
                if cand["wstatus"] == "COMPENSATING" and cand["kind"] != "compensation":
                    continue
                if not _matches(loads(cand["constraints"], {}), labels, n["tenant_id"]):
                    continue
                ten = cand["tenant_id"]
                if ten not in running_by_tenant:
                    running_by_tenant[ten] = c.execute(
                        "SELECT COUNT(*) FROM tasks WHERE tenant_id=? AND status='RUNNING'", (ten,)).scalar() or 0
                tq = self._quotas(c, ten)
                if running_by_tenant[ten] >= int(tq["max_running_tasks"]):
                    continue
                t = c.execute("SELECT * FROM tasks WHERE task_id=?", (cand["task_id"],)).one()
                cap_limit = (tq.get("max_running_per_capability") or {}).get(t["capability"])
                if cap_limit is not None:
                    cap_running = c.execute("SELECT COUNT(*) FROM tasks WHERE tenant_id=? AND capability=? AND"
                                            " status='RUNNING'", (ten, t["capability"])).scalar() or 0
                    if cap_running >= int(cap_limit):
                        continue
                grant = None
                if t["capability"] == "ot.write":
                    try:  # signed before the lease is taken so a missing approval never strands the task
                        grant = self._ot_grant(c, t, p.id, int(t["lease_epoch"]) + 1, now)
                    except ApiError:
                        continue
                lease_until = now + float(t["timeout_s"]) + self.cfg.lease_grace
                ok = c.execute("UPDATE tasks SET status='RUNNING', lease_owner=?, lease_epoch=lease_epoch+1,"
                               " lease_until=?, attempts=attempts+1, updated_at=?, version=version+1"
                               " WHERE task_id=? AND status='READY' AND lease_epoch=?",
                               (p.id, lease_until, now, t["task_id"], t["lease_epoch"])).rowcount
                if not ok:
                    continue
                epoch = int(t["lease_epoch"]) + 1
                c.execute("INSERT INTO attempts(task_id, attempt, node_id, lease_epoch, started_at, status)"
                          " VALUES (?,?,?,?,?,?)", (t["task_id"], t["attempts"] + 1, p.id, epoch, now, "RUNNING"))
                running_by_tenant[ten] += 1
                w = c.execute("SELECT trace_id FROM workflows WHERE workflow_id=?", (t["workflow_id"],)).one()
                out.append({"task_id": t["task_id"], "workflow_id": t["workflow_id"], "tenant_id": ten,
                            "name": t["name"], "capability": t["capability"], "input": loads(t["input"]),
                            "idempotency_key": t["idem_key"], "idempotent": bool(t["idempotent"]),
                            "lease_epoch": epoch, "lease_until": lease_until, "timeout_s": t["timeout_s"],
                            "attempt": t["attempts"] + 1, "checkpoint": loads(t["checkpoint"]),
                            "kind": t["kind"], "traceparent": w["trace_id"] if w else None})
                if grant is not None:
                    out[-1]["grant"] = grant
        self.metrics["claims"] += len(out)
        return out

    def _ot_grant(self, c: Cursor, t: dict, node_id: str, epoch: int, now: float) -> dict:
        a = c.execute("SELECT * FROM approvals WHERE subject_type='task' AND subject_id=? AND status='APPROVED'"
                      " ORDER BY created_at DESC LIMIT 1", (t["task_id"],)).one()
        if a is None or not self.cfg.ot_grant_key:
            raise ApiError(409, "ot_grant_unavailable", "OT write without approved dual approval")
        body = {"task_id": t["task_id"], "tenant_id": t["tenant_id"], "approval_id": a["approval_id"],
                "command_hash": a["command_hash"], "node_id": node_id, "lease_epoch": epoch,
                "site": (loads(t["constraints"], {}) or {}).get("site"),
                "decisions": [{"by": d["by"], "role": d["role"], "decision": d["decision"]}
                              for d in loads(a["decisions"], [])],
                "issued_at": now, "expires_at": now + self.cfg.ot_grant_ttl_s}
        return grants.sign(self.cfg.ot_grant_key, body)

    def _lease_row(self, c: Cursor, p: Principal, task_id: str, epoch: int, statuses: tuple[str, ...],
                   lock_workflow: bool = False) -> dict:
        if p.kind != "node":
            raise ApiError(403, "forbidden", "node credentials required")
        if lock_workflow and self.fu:
            wf = c.execute("SELECT workflow_id FROM tasks WHERE task_id=?", (task_id,)).one()
            if wf:
                c.execute("SELECT 1 FROM workflows WHERE workflow_id=?" + self.fu, (wf["workflow_id"],))
        t = c.execute("SELECT * FROM tasks WHERE task_id=?" + self.fu, (task_id,)).one()
        if t is None:
            raise ApiError(404, "not_found", "not found")
        if t["lease_owner"] != p.id or int(t["lease_epoch"]) != int(epoch) or t["status"] not in statuses:
            raise ApiError(409, "stale_lease", "lease is no longer held by this node")
        return t

    def renew(self, p: Principal, task_id: str, epoch: int) -> dict:
        now = time.time()
        with self.db.tx() as c:
            t = self._lease_row(c, p, task_id, epoch, ("RUNNING",))
            until = now + float(t["timeout_s"]) + self.cfg.lease_grace
            c.execute("UPDATE tasks SET lease_until=? WHERE task_id=? AND lease_owner=? AND lease_epoch=?",
                      (until, task_id, p.id, epoch))
        return {"lease_until": until, "cancel_requested": bool(t["cancel_requested"])}

    def checkpoint(self, p: Principal, task_id: str, epoch: int, state: Any) -> dict:
        state = redact(state)  # defence in depth, as in complete(): checkpoints never persist secrets
        if len(dumps(state)) > MAX_PAYLOAD_BYTES:
            raise ApiError(413, "payload_too_large", "checkpoint too large")
        with self.db.tx() as c:
            self._lease_row(c, p, task_id, epoch, ("RUNNING",))
            c.execute("UPDATE tasks SET checkpoint=?, updated_at=? WHERE task_id=?", (dumps(state), time.time(), task_id))
        return {"ok": True}

    @_schedules
    def complete(self, p: Principal, task_id: str, epoch: int, output: Any) -> dict:
        output = redact(output)  # defence in depth: handler output never persists secrets
        if len(dumps(output)) > MAX_PAYLOAD_BYTES:
            raise ApiError(413, "payload_too_large", "output too large")
        now = time.time()
        with self.db.tx(lock=True) as c:
            try:
                t = self._lease_row(c, p, task_id, epoch, ("RUNNING", "NEEDS_RECONCILIATION"), lock_workflow=True)
            except ApiError as e:
                if e.status == 409:
                    prev = c.execute("SELECT node_id, lease_epoch FROM effects WHERE task_id=?", (task_id,)).one()
                    if prev and prev["node_id"] == p.id and int(prev["lease_epoch"]) == int(epoch):
                        return {"ok": True, "duplicate": True}
                    self.metrics["stale_reports"] += 1
                raise
            c.execute("INSERT INTO effects(idem_key, task_id, tenant_id, node_id, lease_epoch, result, created_at)"
                      " VALUES (?,?,?,?,?,?,?)", (t["idem_key"], task_id, t["tenant_id"], p.id, epoch, dumps(output), now))
            reason = "reconciled by late report from lease holder" if t["status"] == "NEEDS_RECONCILIATION" \
                else t["reason"]
            c.execute("UPDATE tasks SET status='SUCCEEDED', output=?, error=NULL, lease_until=NULL, updated_at=?,"
                      " version=version+1, reason=? WHERE task_id=?", (dumps(output), now, reason, task_id))
            c.execute("UPDATE attempts SET status='SUCCEEDED', finished_at=? WHERE task_id=? AND lease_epoch=?",
                      (now, task_id, epoch))
            c.execute("UPDATE workflows SET dirty=1, updated_at=? WHERE workflow_id=?", (now, t["workflow_id"]))
            self._event(c, t["tenant_id"], t["part"], "task.succeeded", task_id,
                        {"workflow_id": t["workflow_id"], "name": t["name"]})
        self.metrics["completions"] += 1
        return {"ok": True, "duplicate": False}

    @_wakes
    def fail(self, p: Principal, task_id: str, epoch: int, error: dict) -> dict:
        now = time.time()
        category = str(error.get("category") or "transient")
        retryable = bool(error.get("retryable", category in ("transient", "timeout", "rate_limited", "unavailable")))
        msg = redact(str(error.get("message") or category))[:2000]
        with self.db.tx(lock=True) as c:
            t = self._lease_row(c, p, task_id, epoch, ("RUNNING", "NEEDS_RECONCILIATION"), lock_workflow=True)
            c.execute("UPDATE attempts SET status='FAILED', finished_at=?, error=? WHERE task_id=? AND lease_epoch=?",
                      (now, msg, task_id, epoch))
            status, reason, cap, attempts = self._failure_policy(t, category, retryable)
            retry_at = None
            if status == "RETRY_SCHEDULED":
                retry_at = now + min(self.cfg.retry_max_s, self.cfg.retry_base_s * (2 ** max(0, t["attempts"] - 1)))
            c.execute("UPDATE tasks SET status=?, error=?, reason=?, capability=?, attempts=?, retry_at=?,"
                      " lease_until=NULL, updated_at=?, version=version+1 WHERE task_id=?",
                      (status, msg, reason, cap, attempts, retry_at, now, task_id))
            if retry_at is None:
                c.execute("UPDATE workflows SET dirty=1, updated_at=? WHERE workflow_id=?", (now, t["workflow_id"]))
            else:
                c.execute("UPDATE workflows SET dirty=1, updated_at=?, next_check=? WHERE workflow_id=?",
                          (now, retry_at, t["workflow_id"]))
            self._event(c, t["tenant_id"], t["part"], f"task.{status.lower()}", task_id,
                        {"workflow_id": t["workflow_id"], "reason": reason})
        return {"status": status, "reason": reason, "retry_at": retry_at}

    @staticmethod
    def _failure_policy(t: dict, category: str, retryable: bool) -> tuple[str, str, str, int]:
        if category == "canceled" or t["cancel_requested"]:
            return "CANCELED", "canceled on request", t["capability"], t["attempts"]
        if retryable and t["attempts"] < t["max_attempts"]:
            return "RETRY_SCHEDULED", f"retry {t['attempts']}/{t['max_attempts']} after {category}", \
                t["capability"], t["attempts"]
        fb = loads(t["fallback"])
        if fb and fb.get("capability") and fb["capability"] != t["capability"]:
            return "READY", f"fallback to {fb['capability']} after {category}", fb["capability"], 0
        return "FAILED", f"failed: {category}", t["capability"], t["attempts"]

    # ------------------------------------------------------------------ approvals & reconciliation
    def list_approvals(self, p: Principal, status: str = "PENDING") -> list[dict]:
        require(p, "approval.read")
        if p.tenant_id == "*":
            rows = self.db.query("SELECT * FROM approvals WHERE status=? ORDER BY created_at", (status,))
        else:
            rows = self.db.query("SELECT * FROM approvals WHERE status=? AND tenant_id=? ORDER BY created_at",
                                 (status, p.tenant_id))
        for r in rows:
            r["required"] = loads(r["required"], {})
            r["decisions"] = loads(r["decisions"], [])
        return rows

    @_wakes
    def decide(self, p: Principal, approval_id: str, decision: str, *, command_hash: str | None = None,
               note: str = "") -> dict:
        if decision not in ("approve", "reject"):
            raise ApiError(400, "invalid_decision", "approve|reject")
        require(p, "approval.decide")
        now = time.time()
        with self.db.tx(lock=True) as c:
            pre = c.execute("SELECT subject_type, subject_id FROM approvals WHERE approval_id=?", (approval_id,)).one()
            if pre and pre["subject_type"] == "task" and self.fu:
                wf = c.execute("SELECT workflow_id FROM tasks WHERE task_id=?", (pre["subject_id"],)).one()
                if wf:
                    c.execute("SELECT 1 FROM workflows WHERE workflow_id=?" + self.fu, (wf["workflow_id"],))
            a = c.execute("SELECT * FROM approvals WHERE approval_id=?" + self.fu, (approval_id,)).one()
            if a is None:
                raise ApiError(404, "not_found", "not found")
            require(p, "approval.decide", a["tenant_id"])
            if a["status"] != "PENDING":
                raise ApiError(409, "invalid_state", f"approval is {a['status']}")
            if a["expires_at"] and a["expires_at"] < now:
                c.execute("UPDATE approvals SET status='EXPIRED' WHERE approval_id=?", (approval_id,))
                raise ApiError(409, "expired", "approval expired")
            if command_hash is not None and command_hash != a["command_hash"]:
                raise ApiError(409, "command_mismatch", "approval is bound to a different command")
            req = loads(a["required"], {})
            if a["requested_by"] == p.id and not req.get("allow_self"):
                raise ApiError(403, "separation_of_duties", "requester cannot approve own request")
            decs = loads(a["decisions"], [])
            if any(d["by"] == p.id for d in decs):
                raise ApiError(409, "already_decided", "principal already decided")
            site = req.get("site")
            if site:
                require(p, "approval.decide", a["tenant_id"], site=site)
            roles_needed: list[str] = list(req.get("roles") or ["approver"])
            role_used = next((r for r in roles_needed if r in p.roles and
                              r not in [d.get("role") for d in decs if req.get("distinct_roles")]), None)
            if role_used is None and (req.get("strict_roles") or not p.is_platform_admin):
                raise ApiError(403, "role_required", f"one of roles {roles_needed} required")
            decs.append({"by": p.id, "role": role_used, "decision": decision, "at": now, "note": note[:500]})
            status = "PENDING"
            if decision == "reject":
                status = "REJECTED"
            else:
                approvals = [d for d in decs if d["decision"] == "approve"]
                if req.get("distinct_roles"):
                    have = {d["role"] for d in approvals}
                    if set(roles_needed) <= have:
                        status = "APPROVED"
                elif len(approvals) >= int(req.get("count") or 1):
                    status = "APPROVED"
            c.execute("UPDATE approvals SET decisions=?, status=? WHERE approval_id=?", (dumps(decs), status, approval_id))
            if a["subject_type"] == "task" and status in ("APPROVED", "REJECTED"):
                t = c.execute("SELECT * FROM tasks WHERE task_id=?", (a["subject_id"],)).one()
                if t and t["status"] == "WAITING_APPROVAL":
                    new = "READY" if status == "APPROVED" else "FAILED"
                    c.execute("UPDATE tasks SET status=?, reason=?, updated_at=? WHERE task_id=?",
                              (new, f"approval {status.lower()} by {p.id}", now, t["task_id"]))
                    c.execute("UPDATE workflows SET dirty=1 WHERE workflow_id=?", (t["workflow_id"],))
            self._audit(c, p.id, f"approval.{decision}", a["tenant_id"], approval_id,
                        {"subject": f"{a['subject_type']}:{a['subject_id']}", "status": status, "role": role_used})
        return {"approval_id": approval_id, "status": status, "decisions": decs}

    def create_approval(self, c: Cursor, *, tenant: str, subject_type: str, subject_id: str, command: Any,
                        required: dict, requested_by: str, ttl_s: float | None = 86400, reason: str = "") -> dict:
        aid = "apr_" + uuid.uuid4().hex[:16]
        ch = hashlib.sha256(dumps(command).encode()).hexdigest()
        now = time.time()
        c.execute("INSERT INTO approvals(approval_id, tenant_id, subject_type, subject_id, command_hash, required,"
                  " status, requested_by, created_at, expires_at, reason) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                  (aid, tenant, subject_type, subject_id, ch, dumps(required), "PENDING", requested_by, now,
                   now + ttl_s if ttl_s else None, reason))
        return {"approval_id": aid, "command_hash": ch}

    @_wakes
    def reconcile(self, p: Principal, task_id: str, outcome: str, note: str = "", output: Any = None) -> dict:
        """Human/operator resolution of a NEEDS_RECONCILIATION task after checking the external system."""
        if outcome not in ("succeeded", "failed", "retry"):
            raise ApiError(400, "invalid_outcome", "succeeded|failed|retry")
        now = time.time()
        with self.db.tx(lock=True) as c:
            pre = c.execute("SELECT workflow_id FROM tasks WHERE task_id=?", (task_id,)).one()
            if pre and self.fu:
                c.execute("SELECT 1 FROM workflows WHERE workflow_id=?" + self.fu, (pre["workflow_id"],))
            t = c.execute("SELECT * FROM tasks WHERE task_id=?" + self.fu, (task_id,)).one()
            if t is None:
                raise ApiError(404, "not_found", "not found")
            require(p, "task.reconcile", t["tenant_id"])
            if t["status"] != "NEEDS_RECONCILIATION":
                raise ApiError(409, "invalid_state", f"task is {t['status']}")
            new = {"succeeded": "SUCCEEDED", "failed": "FAILED", "retry": "READY"}[outcome]
            c.execute("UPDATE tasks SET status=?, output=?, reason=?, lease_owner=?, updated_at=?, version=version+1"
                      " WHERE task_id=?",
                      (new, dumps(output) if output is not None else t["output"], f"reconciled by {p.id}: {note}"[:500],
                       None if new == "READY" else t["lease_owner"], now, task_id))
            c.execute("UPDATE dead_letters SET status='RESOLVED', resolved_by=?, resolved_at=? WHERE source="
                      "'reconciliation' AND ref_id=? AND status='OPEN'", (p.id, now, task_id))
            c.execute("UPDATE workflows SET dirty=1 WHERE workflow_id=?", (t["workflow_id"],))
            self._audit(c, p.id, "task.reconcile", t["tenant_id"], task_id, {"outcome": outcome, "note": note})
        return {"task_id": task_id, "status": new}

    # ------------------------------------------------------------------ scheduler (partition owner only)
    def scheduler_pass(self, *, batch: int = 200, light: bool = False) -> dict:
        """Advance dirtied workflows on held partitions.

        ``light`` is the event-driven pass (UAO-X10-006): one query across all
        held partitions for dirtied/due workflows, and nothing else. Lease
        recovery, node expiry and partition hooks are time-based sweeps, not
        event responses, so they stay on the tick-cadence full pass -- running
        them per submit/complete was the CPU cost of the wakeup (per-partition
        recovery + workflow queries on every event, on PostgreSQL too). Native
        executors still run in a light pass when a workflow advanced, since
        promotion is what makes their tasks READY. Correctness never depends
        on the light pass: the full tick pass redoes everything it skips.
        """
        self.metrics["scheduler_passes"] += 1
        if light:
            self.metrics["scheduler_light_passes"] += 1
        stats = {"workflows": 0, "recovered": 0, "fenced": 0, "light": int(light)}
        held = list(self.leases.held)
        if not held:
            return stats
        claimable = False  # a task may have become claimable: lease polls are worth waking
        again = False  # dirty work remains that only another pass can advance (saga, native, batch)
        if light:
            marks = ",".join("?" * len(held))
            rows = self.db.query(
                "SELECT workflow_id, part FROM workflows WHERE part IN (" + marks + ")"
                " AND status IN ('RUNNING','COMPENSATING')"
                " AND (dirty=1 OR (next_check>0 AND next_check<=?)) ORDER BY priority DESC, updated_at LIMIT ?",
                (*held, time.time(), batch))
            advanced_parts: set[int] = set()
            for r in rows:
                try:
                    changed, more = self._advance(r["part"], r["workflow_id"])
                except FencedError:
                    stats["fenced"] += 1
                    self.metrics["fenced_rejections"] += 1
                    continue
                stats["workflows"] += 1
                advanced_parts.add(r["part"])
                claimable = claimable or changed
                again = again or more
            again = again or len(rows) >= batch
            if self.native_executors and advanced_parts:
                for part in sorted(advanced_parts):
                    try:
                        again = bool(self._run_native(part)) or again
                    except FencedError:
                        stats["fenced"] += 1
                        self.metrics["fenced_rejections"] += 1
        else:
            # Mark silent nodes OFFLINE before recovering leases, so a node that crossed node_ttl in
            # this pass has its tasks recovered in the same pass instead of one tick later (UAO-X10-005).
            if 0 in self.leases.held:
                try:
                    self._expire_nodes()
                except FencedError:
                    self.metrics["fenced_rejections"] += 1
            for part in held:
                try:
                    stats["recovered"] += self._recover_leases(part)
                    now = time.time()
                    wids = [r["workflow_id"] for r in self.db.query(
                        "SELECT workflow_id FROM workflows WHERE part=? AND status IN ('RUNNING','COMPENSATING')"
                        " AND (dirty=1 OR (next_check>0 AND next_check<=?)) ORDER BY priority DESC, updated_at"
                        " LIMIT ?",
                        (part, now, batch))]
                    for wid in wids:
                        changed, more = self._advance(part, wid)
                        stats["workflows"] += 1
                        claimable = claimable or changed
                        again = again or more
                    again = again or len(wids) >= batch
                    if self.native_executors:
                        again = bool(self._run_native(part)) or again
                    for hook in self.part_hooks:
                        hook(part)
                except FencedError:
                    stats["fenced"] += 1
                    self.metrics["fenced_rejections"] += 1
        if claimable or stats["recovered"]:
            # dependencies satisfied, retries due or leases requeued (ADR-0024). A pass that
            # only finished workflows wakes nobody: no task became claimable, and waking
            # every lease poll (plus a broadcast) for it is pure empty claim queries.
            self.notify_ready()
        if again:
            # e.g. saga compensation tasks were just created PENDING with dirty=1: advance
            # them now instead of at the next tick. Local only; this replica owns the work.
            self.wake_scheduler(broadcast=False)
        return stats

    def _run_native(self, part: int, batch: int = 50) -> int:
        """Run READY native tasks on one partition; return how many executed (each dirties its workflow)."""
        ran = 0
        rows = self.db.query(
            "SELECT t.task_id, p.executor FROM tasks t JOIN task_policies p ON p.task_id=t.task_id"
            " JOIN workflows w ON w.workflow_id=t.workflow_id WHERE t.part=? AND t.status='READY'"
            " AND p.executor IS NOT NULL AND (w.status='RUNNING' OR (w.status='COMPENSATING' AND"
            " t.kind='compensation')) ORDER BY t.priority DESC,"
            " t.created_at LIMIT ?", (part, batch))
        for r in rows:
            fn = self.native_executors.get(r["executor"])
            if fn is None:
                continue
            with self.db.tx(lock=True) as c:
                self.leases.fence(c, part, kind="native.exec", ref=r["task_id"])
                t = c.execute("SELECT * FROM tasks WHERE task_id=?" + self.fu, (r["task_id"],)).one()
                if t is None or t["status"] != "READY":
                    continue
                c.execute("UPDATE tasks SET attempts=attempts+1 WHERE task_id=?", (t["task_id"],))
                ran += 1
                try:
                    fn(c, self, t)
                except ApiError as e:
                    self.native_finish(c, t, "FAILED", error=f"{e.code}: {e.message}")
        return ran

    def native_finish(self, c: Cursor, t: dict, status: str, *, output: Any = None, error: str | None = None,
                      reason: str | None = None) -> None:
        """Terminal transition for tasks executed by the control plane (caller holds a fenced transaction)."""
        now = time.time()
        output = redact(output)
        if status == "SUCCEEDED":
            c.execute("INSERT INTO effects(idem_key, task_id, tenant_id, node_id, lease_epoch, result, created_at)"
                      " VALUES (?,?,?,?,?,?,?)", (t["idem_key"], t["task_id"], t["tenant_id"], self.member_id,
                                                  t["lease_epoch"], dumps(output), now))
        c.execute("UPDATE tasks SET status=?, output=?, error=?, reason=?, updated_at=?, version=version+1"
                  " WHERE task_id=?", (status, dumps(output) if output is not None else None,
                                       redact(error)[:2000] if error else None, reason or status.lower(), now,
                                       t["task_id"]))
        c.execute("UPDATE workflows SET dirty=1, updated_at=? WHERE workflow_id=?", (now, t["workflow_id"]))
        self._event(c, t["tenant_id"], t["part"], f"task.{status.lower()}", t["task_id"],
                    {"workflow_id": t["workflow_id"], "name": t["name"], "reason": reason})

    def _expire_nodes(self) -> None:
        # Only ACTIVE nodes go OFFLINE. A DRAINING node keeps its status however stale its heartbeat:
        # flipping it to OFFLINE would let a later heartbeat revive it to ACTIVE (heartbeat revives
        # OFFLINE only), silently undoing the drain. _recover_leases treats a silent DRAINING node
        # exactly like an OFFLINE one, so recovery speed does not depend on the flip (UAO-X10-005).
        cutoff = time.time() - self.cfg.node_ttl
        stale = self.db.query("SELECT node_id, tenant_id FROM nodes WHERE status='ACTIVE' AND"
                              " last_heartbeat<?", (cutoff,))
        if not stale:
            return
        with self.db.tx(lock=True) as c:
            self.leases.fence(c, 0, kind="nodes.offline")
            for n in stale:
                if c.execute("UPDATE nodes SET status='OFFLINE' WHERE node_id=? AND last_heartbeat<? AND"
                             " status='ACTIVE'", (n["node_id"], cutoff)).rowcount:
                    self._audit(c, self.member_id, "node.offline", n["tenant_id"], n["node_id"])
                    self._event(c, n["tenant_id"], 0, "node.offline", n["node_id"], {})

    def _recover_leases(self, part: int) -> int:
        # A RUNNING task is recoverable when its lease expired, OR when its owner node is known
        # silent on BOTH independent liveness signals (UAO-X10-005, ADR-0030): heartbeat older
        # than node_ttl (OFFLINE, or DRAINING that silent) AND no lease claim/renewal for longer
        # than the renewal-silence threshold below. Heartbeat and renewal run on independent
        # worker threads and renew() does not touch last_heartbeat, so heartbeat silence alone
        # can be a dead heartbeat thread on a node still executing and renewing -- recovering
        # then would requeue a live idempotent task or push a live non-idempotent one into
        # reconciliation. The last claim/renew instant is lease_until - timeout_s - lease_grace,
        # since claim and renew both set lease_until = now + timeout_s + lease_grace.
        # The renewal threshold is NOT node_ttl alone: the worker renews every
        # clamp(timeout_s/3, 0.2s, 5s) (_renew_loop), so at node_ttl <= 5s a threshold of
        # node_ttl is crossed before the first scheduled renewal and the dual-silence guard is
        # breached on a live task (reproduced: node_ttl=1s, dead heartbeat, non-idempotent
        # sleep(8) entered NEEDS_RECONCILIATION after ~1.2s). Renewal silence therefore has an
        # independent floor of three maximum renew intervals, max(node_ttl, 3*5s): with renewals
        # at T, T+5, T+10, a 2-interval floor is crossed just after T+10 if only the T+5 renewal
        # was missed and the T+10 request is delayed, so 2 intervals do not prove two missed
        # renewals; 3 intervals do. Early recovery is therefore bounded by 15s at or below the
        # default node_ttl=10s.
        # Waiting out the remaining lease (timeout_s + grace) after the node is already known dead
        # only adds latency; the transition taken is identical either way, so fencing is unchanged:
        # idempotent tasks requeue and the next claim bumps lease_epoch (the old holder's renew/
        # complete then gets 409 stale_lease), non-idempotent tasks go to NEEDS_RECONCILIATION and
        # are never re-dispatched automatically, and a late report from the same owner+epoch still
        # resolves reconciliation exactly once via the effects ledger.
        now = time.time()
        cutoff = now - self.cfg.node_ttl
        renew_silence_s = max(self.cfg.node_ttl, 3 * limits.MAX_LEASE_RENEW_INTERVAL_S)
        renew_cutoff = now - renew_silence_s
        expired = self.db.query(
            "SELECT t.task_id, t.workflow_id FROM tasks t LEFT JOIN nodes nd ON nd.node_id=t.lease_owner"
            " WHERE t.part=? AND t.status='RUNNING' AND (t.lease_until<?"
            " OR (nd.status IN ('OFFLINE','DRAINING') AND nd.last_heartbeat<?"
            " AND t.lease_until - t.timeout_s - ? < ?))"
            " ORDER BY t.workflow_id",
            (part, now, cutoff, self.cfg.lease_grace, renew_cutoff))
        if not expired:
            return 0
        n = 0
        with self.db.tx(lock=True) as c:
            self.leases.fence(c, part, kind="lease.recover", ref=str(len(expired)))
            for row in expired:
                if self.fu:
                    c.execute("SELECT 1 FROM workflows WHERE workflow_id=?" + self.fu, (row["workflow_id"],))
                t = c.execute("SELECT * FROM tasks WHERE task_id=?" + self.fu, (row["task_id"],)).one()
                if t is None or t["status"] != "RUNNING":
                    continue
                lease_expired = t["lease_until"] is not None and t["lease_until"] < now
                early = False
                if not lease_expired:
                    # Re-check dual silence inside the fenced transaction (locking the node row on
                    # PostgreSQL serializes against a concurrent heartbeat; the task row lock
                    # above serializes against a concurrent renew, which takes the same lock in
                    # _lease_row): a node that heartbeated or renewed since the candidate scan
                    # keeps its lease.
                    nd = c.execute("SELECT status, last_heartbeat FROM nodes WHERE node_id=?" + self.fu,
                                   (t["lease_owner"],)).one()
                    last_renew = (t["lease_until"] - float(t["timeout_s"]) - self.cfg.lease_grace
                                  if t["lease_until"] is not None else None)
                    early = bool(nd and nd["status"] in ("OFFLINE", "DRAINING")
                                 and nd["last_heartbeat"] < cutoff
                                 and last_renew is not None and last_renew < renew_cutoff)
                    if not early:
                        continue
                cause = "lease expired" if lease_expired else \
                    (f"node silent (heartbeat stale > {self.cfg.node_ttl:g}s and lease renewal "
                     f"stale > {renew_silence_s:g}s); lease recovered early")
                c.execute("UPDATE attempts SET status='LEASE_EXPIRED', finished_at=? WHERE task_id=? AND lease_epoch=?",
                          (now, t["task_id"], t["lease_epoch"]))
                if t["cancel_requested"]:
                    new, reason = "CANCELED", f"{cause} after cancel request"
                elif t["idempotent"] and t["attempts"] < t["max_attempts"]:
                    new, reason = "READY", f"{cause} on {t['lease_owner']} (epoch {t['lease_epoch']}); requeued"
                elif t["idempotent"]:
                    new, reason = "FAILED", f"{cause}; attempts exhausted"
                else:
                    new, reason = "NEEDS_RECONCILIATION", (f"{cause} on {t['lease_owner']}; non-idempotent effect"
                                                           " state unknown; operator must verify")
                    c.execute("INSERT INTO dead_letters(source, ref_id, tenant_id, payload, error, created_at)"
                              " VALUES (?,?,?,?,?,?)", ("reconciliation", t["task_id"], t["tenant_id"],
                                                        dumps({"workflow_id": t["workflow_id"], "name": t["name"],
                                                               "node": t["lease_owner"]}), reason, now))
                    self.metrics["reconciliations"] += 1
                # lease_owner/epoch stay so a late report from the same holder is recognised for reconciliation;
                # a requeued task gets a new epoch at the next claim, which fences the old holder out.
                c.execute("UPDATE tasks SET status=?, reason=?, lease_until=NULL, updated_at=?, version=version+1"
                          " WHERE task_id=?", (new, reason, now, t["task_id"]))
                c.execute("UPDATE workflows SET dirty=1 WHERE workflow_id=?", (t["workflow_id"],))
                self._event(c, t["tenant_id"], part, f"task.{new.lower()}", t["task_id"], {"reason": reason})
                n += 1
                if early:
                    self.metrics["early_recoveries"] = self.metrics.get("early_recoveries", 0) + 1
        self.metrics["recovered_leases"] += n
        return n

    def _advance(self, part: int, wid: str) -> tuple[bool, bool]:
        """Advance one workflow. Returns (changed, again): ``changed`` = a task
        transitioned, so something may have become claimable; ``again`` = the
        workflow was left dirty for a follow-up pass (saga compensation)."""
        now = time.time()
        with self.db.tx(lock=True) as c:
            self.leases.fence(c, part, kind="workflow.advance", ref=wid)
            w = c.execute("SELECT * FROM workflows WHERE workflow_id=?" + self.fu, (wid,)).one()
            if w is None or w["status"] not in WF_ACTIVE:
                return False, False
            tasks = c.execute("SELECT * FROM tasks WHERE workflow_id=? ORDER BY created_at", (wid,)).all()
            by_name = {t["name"]: t for t in tasks}
            changed = False
            next_check = 0.0
            if w["deadline"] and w["deadline"] < now and w["status"] == "RUNNING":
                c.execute("UPDATE tasks SET status='CANCELED', reason='deadline exceeded', updated_at=? WHERE"
                          " workflow_id=? AND status IN ('PENDING','READY','RETRY_SCHEDULED','WAITING_APPROVAL','WAITING_HUMAN')",
                          (now, wid))
                c.execute("UPDATE tasks SET cancel_requested=1 WHERE workflow_id=? AND status='RUNNING'", (wid,))
                c.execute("UPDATE workflows SET status='FAILED', reason='deadline exceeded', updated_at=?, dirty=0"
                          " WHERE workflow_id=?", (now, wid))
                self._event(c, w["tenant_id"], part, "workflow.failed", wid, {"reason": "deadline exceeded"})
                self._audit(c, self.member_id, "workflow.deadline", w["tenant_id"], wid)
                return False, False
            for t in tasks:
                st = t["status"]
                if st == "PENDING" and (w["status"] == "RUNNING" or t["kind"] == "compensation"):
                    deps = [by_name[d] for d in loads(t["deps"], [])]
                    if any(d["status"] in ("FAILED", "CANCELED", "SKIPPED", "NEEDS_RECONCILIATION_FAILED")
                           for d in deps):
                        self._set(c, t, "SKIPPED", "dependency did not succeed")
                        changed = True
                    elif all(d["status"] == "SUCCEEDED" for d in deps):
                        inp = loads(t["input"])
                        if _has_refs(inp):  # bind upstream outputs now, before approval hashing/claiming
                            inp = _resolve_refs(inp, by_name)
                            c.execute("UPDATE tasks SET input=? WHERE task_id=?", (dumps(inp), t["task_id"]))
                            t["input"] = dumps(inp)
                        if t["requires_approval"]:
                            self._set(c, t, "WAITING_APPROVAL", "approval required before execution")
                            tp = c.execute("SELECT approval FROM task_policies WHERE task_id=?",
                                           (t["task_id"],)).one()
                            required = loads(tp["approval"]) if tp and tp["approval"] else None
                            self.create_approval(c, tenant=t["tenant_id"], subject_type="task",
                                                 subject_id=t["task_id"],
                                                 command={"capability": t["capability"], "input": loads(t["input"])},
                                                 required=required or {"roles": ["approver"], "count": 1},
                                                 requested_by=w["created_by"], reason=f"task {t['name']}")
                            self._event(c, t["tenant_id"], part, "approval.requested", t["task_id"],
                                        {"workflow_id": wid})
                        else:
                            self._set(c, t, "READY", "dependencies satisfied")
                        changed = True
                elif st == "RETRY_SCHEDULED":
                    if t["retry_at"] is None or t["retry_at"] <= now:
                        self._set(c, t, "READY", "retry due")
                        changed = True
                    else:
                        next_check = t["retry_at"] if not next_check else min(next_check, t["retry_at"])
            tasks = c.execute("SELECT * FROM tasks WHERE workflow_id=? ORDER BY created_at", (wid,)).all()
            statuses = [t["status"] for t in tasks]
            again = False
            if all(s in TERMINAL for s in statuses):
                again = self._finish(c, part, w, tasks)
            else:
                if w["deadline"]:
                    next_check = min(next_check, w["deadline"]) if next_check else w["deadline"]
                c.execute("UPDATE workflows SET dirty=0, next_check=?, updated_at=? WHERE workflow_id=?",
                          (next_check, now, wid))
            if changed:
                c.execute("INSERT INTO checkpoints(workflow_id, at, state) VALUES (?,?,?)",
                          (wid, now, dumps({t["name"]: t["status"] for t in tasks})))
            return changed, again

    def _set(self, c: Cursor, t: dict, status: str, reason: str) -> None:
        c.execute("UPDATE tasks SET status=?, reason=?, updated_at=?, version=version+1 WHERE task_id=?",
                  (status, reason, time.time(), t["task_id"]))
        t["status"] = status

    def _finish(self, c: Cursor, part: int, w: dict, tasks: list[dict]) -> bool:
        """Finish a workflow, or start saga compensation. Returns True when
        compensation tasks were created PENDING with dirty=1, so the caller
        should run another pass immediately to promote them."""
        now = time.time()
        wid = w["workflow_id"]
        normal = [t for t in tasks if t["kind"] == "normal"]
        failed = [t for t in normal if t["status"] in ("FAILED", "CANCELED")]
        if w["status"] == "RUNNING" and failed:
            comp = [t for t in normal if t["status"] == "SUCCEEDED" and t["compensation"]]
            if comp:
                prev = None
                for t in sorted(comp, key=lambda x: x["updated_at"] or 0, reverse=True):
                    spec = loads(t["compensation"], {})
                    name = f"compensate:{t['name']}"
                    tid = "t_" + uuid.uuid4().hex
                    c.execute("INSERT INTO tasks(task_id, workflow_id, tenant_id, part, name, capability, status, deps,"
                              " input, constraints, idempotent, idem_key, max_attempts, priority, timeout_s, created_at,"
                              " updated_at, kind) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (tid, wid, t["tenant_id"], part, name, spec.get("capability"), "PENDING",
                               dumps([prev] if prev else []),
                               dumps({"original_task": t["name"], "original_output": loads(t["output"]),
                                      **(spec.get("input") or {})}), t["constraints"], 1,
                               hashlib.sha256(f"comp:{t['idem_key']}".encode()).hexdigest(), 5, 100,
                               float(spec.get("timeout_s") or 60), now, now, "compensation"))
                    ccap = str(spec.get("capability") or "")
                    if ccap.startswith(RESERVED_PREFIXES):
                        c.execute("INSERT INTO task_policies(task_id, tenant_id, approval, executor, created_at)"
                                  " VALUES (?,?,?,?,?)", (tid, t["tenant_id"], None, ccap.split(".", 1)[0] + ".", now))
                    prev = name
                c.execute("UPDATE workflows SET status='COMPENSATING', reason=?, dirty=1, updated_at=? WHERE"
                          " workflow_id=?", (f"saga compensation after failure of {failed[0]['name']}", now, wid))
                self._event(c, w["tenant_id"], part, "workflow.compensating", wid, {"failed": failed[0]["name"]})
                self._audit(c, self.member_id, "workflow.compensate", w["tenant_id"], wid,
                            {"compensations": len(comp), "failed": failed[0]["name"]})
                return True
        if w["status"] == "COMPENSATING":
            comp_ok = all(t["status"] == "SUCCEEDED" for t in tasks if t["kind"] == "compensation")
            status = "FAILED"
            reason = "compensated" if comp_ok else "compensation incomplete; manual action required"
        elif failed:
            status, reason = "FAILED", f"task {failed[0]['name']} {failed[0]['status'].lower()}: {failed[0]['reason']}"
        else:
            status, reason = "SUCCEEDED", "all tasks succeeded" if all(
                t["status"] == "SUCCEEDED" for t in normal) else "completed with skipped tasks"
        result = {t["name"]: loads(t["output"]) for t in normal if t["status"] == "SUCCEEDED"}
        c.execute("UPDATE workflows SET status=?, reason=?, result=?, dirty=0, updated_at=?, version=version+1"
                  " WHERE workflow_id=?", (status, reason, dumps(result), now, wid))
        self._event(c, w["tenant_id"], part, f"workflow.{status.lower()}", wid, {"reason": reason})
        self._audit(c, self.member_id, f"workflow.{status.lower()}", w["tenant_id"], wid, {"reason": reason})
        return False

    # ------------------------------------------------------------------ introspection
    def cluster(self, p: Principal) -> dict:
        require(p, "cluster.read")
        return {"members": self.db.query("SELECT member_id, address, version, started_at, last_seen FROM cp_members"
                                         " ORDER BY member_id"),
                "partitions": self.db.query("SELECT part, owner, epoch, lease_until FROM cp_partitions ORDER BY part"),
                "self": self.member_id, "held": sorted(self.leases.held), "now": time.time()}

    def dlq(self, p: Principal, status: str = "OPEN") -> list[dict]:
        require(p, "dlq.read")
        if p.tenant_id == "*":
            return self.db.query("SELECT * FROM dead_letters WHERE status=? ORDER BY id", (status,))
        return self.db.query("SELECT * FROM dead_letters WHERE status=? AND tenant_id=? ORDER BY id",
                             (status, p.tenant_id))


def _refs(value: Any) -> list[str]:
    """``{"$ref": "<task>.output.<path>"}`` placeholders inside a task input."""
    out: list[str] = []
    if isinstance(value, dict):
        if set(value) == {"$ref"} and isinstance(value["$ref"], str):
            return [value["$ref"]]
        for v in value.values():
            out += _refs(v)
    elif isinstance(value, list):
        for v in value:
            out += _refs(v)
    return out


def _has_refs(value: Any) -> bool:
    return bool(_refs(value))


def _resolve_refs(value: Any, by_name: dict) -> Any:
    if isinstance(value, dict):
        if set(value) == {"$ref"} and isinstance(value["$ref"], str):
            parts = value["$ref"].split(".")
            dep = by_name.get(parts[0])
            cur: Any = {"output": loads(dep["output"]) if dep else None}
            for key in parts[1:]:
                if isinstance(cur, dict):
                    cur = cur.get(key)
                elif isinstance(cur, list) and key.isdigit() and int(key) < len(cur):
                    cur = cur[int(key)]
                else:
                    cur = None
            return cur
        return {k: _resolve_refs(v, by_name) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_refs(v, by_name) for v in value]
    return value


def _matches(constraints: dict, labels: dict, node_tenant: str) -> bool:
    if node_tenant == "*" and constraints.get("isolation") == "dedicated":
        return False
    for key in ("pool", "site", "zone", "arch"):
        if constraints.get(key) is not None and labels.get(key) != constraints[key]:
            return False
    order = {"untrusted": 0, "standard": 1, "trusted": 2, "ot": 3}
    need = constraints.get("min_trust")
    if need and order.get(labels.get("trust", "standard"), 1) < order.get(need, 1):
        return False
    if constraints.get("max_trust") and order.get(labels.get("trust", "standard"), 1) > order.get(
            constraints["max_trust"], 3):
        return False
    scopes = constraints.get("data_scopes")
    if scopes:
        have = set(str(labels.get("data_scopes", "")).split(",")) if isinstance(labels.get("data_scopes"), str) \
            else set(labels.get("data_scopes") or [])
        if not set(scopes) <= have:
            return False
    for k, v in (constraints.get("labels") or {}).items():
        if str(labels.get(k)) != str(v):
            return False
    return True


def _check_acyclic(tasks: list[dict]) -> None:
    deps = {t["name"]: list(t.get("deps") or []) for t in tasks}
    state: dict[str, int] = {}

    def visit(n: str, stack: list[str]) -> None:
        if state.get(n) == 2:
            return
        if state.get(n) == 1:
            raise ApiError(400, "cyclic_workflow", "dependency cycle: " + " -> ".join(stack + [n]))
        state[n] = 1
        for d in deps[n]:
            visit(d, stack + [n])
        state[n] = 2

    for n in deps:
        visit(n, [])
