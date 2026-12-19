"""Identity, RBAC + ABAC and tenant scoping for the control plane (B-11, ADR-0009).

* Human/service API tokens and node tokens are random bearer secrets; only their
  SHA-256 hashes are stored. Tokens are shown exactly once at creation.
* Every request resolves to a :class:`Principal` bound to exactly one tenant
  (``*`` only for platform administrators).
* RBAC decides *what* a principal may do; ABAC attributes (``sites``) narrow
  *where*; tenant scoping is enforced in every query by the service layer.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .db import Database, dumps, loads
from .secrets import new_token, token_hash

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "platform_admin": frozenset({"*"}),
    "tenant_admin": frozenset({"workflow.*", "task.*", "node.*", "dlq.*", "audit.*", "approval.*", "token.create",
                               "enrollment.create", "subscription.*", "entity.*", "knowledge.*", "ot.*", "plan.*",
                               "tenant.read", "cluster.read", "human.*", "artifact.*"}),
    "operator": frozenset({"workflow.read", "workflow.control", "task.read", "task.reconcile", "node.read",
                           "node.drain", "dlq.read", "dlq.replay", "cluster.read", "entity.read", "ot.read",
                           "human.read", "plan.read", "artifact.read"}),
    "submitter": frozenset({"workflow.submit", "workflow.read", "task.read", "entity.read", "entity.write",
                            "knowledge.read", "knowledge.write", "plan.create", "plan.read", "human.read",
                            "artifact.read", "artifact.write"}),
    "approver": frozenset({"approval.read", "approval.decide", "workflow.read", "task.read"}),
    "viewer": frozenset({"workflow.read", "task.read", "node.read", "cluster.read", "entity.read",
                         "knowledge.read", "approval.read", "plan.read", "human.read", "ot.read", "artifact.read"}),
    "auditor": frozenset({"audit.read", "audit.verify", "workflow.read", "task.read", "approval.read",
                          "artifact.read"}),
    "safety_officer": frozenset({"approval.read", "approval.decide", "ot.read", "ot.stop", "workflow.read",
                                 "task.read"}),
    "facility_owner": frozenset({"approval.read", "approval.decide", "ot.read", "workflow.read", "task.read"}),
    "ot_operator": frozenset({"ot.read", "ot.request", "ot.stop"}),
    "worker": frozenset({"human.read", "human.act"}),
}

NODE_PERMISSIONS = frozenset({"node.self"})


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


@dataclass
class Principal:
    kind: str  # "user" | "node"
    id: str
    tenant_id: str
    roles: tuple[str, ...] = ()
    attrs: dict[str, Any] = field(default_factory=dict)
    token_id: str | None = None

    @property
    def is_platform_admin(self) -> bool:
        return "platform_admin" in self.roles

    def permissions(self) -> set[str]:
        if self.kind == "node":
            return set(NODE_PERMISSIONS)
        out: set[str] = set()
        for r in self.roles:
            out |= ROLE_PERMISSIONS.get(r, frozenset())
        return out

    def can(self, perm: str) -> bool:
        perms = self.permissions()
        if "*" in perms or perm in perms:
            return True
        prefix = perm.split(".", 1)[0] + ".*"
        return prefix in perms

    def sites(self) -> set[str] | None:
        s = self.attrs.get("sites")
        return None if s is None else set(s)


def require(p: Principal, perm: str, tenant_id: str | None = None, *, site: str | None = None) -> None:
    if not p.can(perm):
        raise AuthError(403, "forbidden", f"missing permission {perm}")
    if tenant_id is not None and p.tenant_id != "*" and tenant_id != p.tenant_id:
        # Do not reveal existence of other tenants' objects.
        raise AuthError(404, "not_found", "not found")
    if site is not None:
        allowed = p.sites()
        if allowed is not None and site not in allowed:
            raise AuthError(403, "abac_denied", f"principal not allowed for site {site}")


def scope_tenant(p: Principal, requested: str | None) -> str:
    """Return the tenant a request acts on. Non-platform principals cannot choose another tenant."""
    if p.tenant_id == "*":
        if not requested:
            raise AuthError(400, "tenant_required", "platform admin must name a tenant")
        return requested
    if requested and requested != p.tenant_id:
        raise AuthError(403, "cross_tenant", "cross-tenant access denied")
    return p.tenant_id


def new_token_id() -> str:
    """Public, non-secret identifier of an API token (safe to log and audit)."""
    return "tok_" + uuid.uuid4().hex[:12]


def create_api_token(db: Database, *, token_id: str, tenant_id: str, principal: str, roles: list[str],
                     attrs: dict | None = None, ttl_s: float | None = None) -> str:
    """Store the hash of a new API token under the caller-chosen public ``token_id``; return the secret once.

    The id is generated by the caller (``new_token_id``) so audit records never derive from the secret value."""
    unknown = [r for r in roles if r not in ROLE_PERMISSIONS]
    if unknown:
        raise AuthError(400, "unknown_role", f"unknown roles {unknown}")
    if "platform_admin" in roles and tenant_id != "*":
        raise AuthError(400, "invalid_role", "platform_admin must use tenant '*'")
    token = new_token("uaot")
    tid = token_id
    now = time.time()
    with db.tx(lock=True) as c:
        if tenant_id != "*" and c.execute("SELECT 1 FROM tenants WHERE tenant_id=?", (tenant_id,)).one() is None:
            c.execute("INSERT INTO tenants(tenant_id, name, quotas, created_at) VALUES (?,?,?,?)",
                      (tenant_id, tenant_id, "{}", now))
        c.execute("INSERT INTO api_tokens(token_hash, token_id, tenant_id, principal, roles, attrs, created_at, expires_at)"
                  " VALUES (?,?,?,?,?,?,?,?)",
                  (token_hash(token), tid, tenant_id, principal, dumps(sorted(roles)), dumps(attrs or {}), now,
                   now + ttl_s if ttl_s else None))
    return token


def authenticate(db: Database, header: str | None) -> Principal:
    if not header or not header.startswith("Bearer "):
        raise AuthError(401, "unauthenticated", "missing bearer token")
    token = header[7:].strip()
    h = token_hash(token)
    now = time.time()
    if token.startswith("uaon_"):
        row = db.query_one("SELECT node_id, tenant_id, status FROM nodes WHERE token_hash=?", (h,))
        if row is None or row["status"] == "DEREGISTERED":
            raise AuthError(401, "unauthenticated", "invalid node token")
        return Principal("node", row["node_id"], row["tenant_id"])
    row = db.query_one("SELECT * FROM api_tokens WHERE token_hash=?", (h,))
    if row is None or row["revoked"] or (row["expires_at"] and row["expires_at"] < now):
        raise AuthError(401, "unauthenticated", "invalid token")
    if row["tenant_id"] != "*":
        t = db.query_one("SELECT disabled FROM tenants WHERE tenant_id=?", (row["tenant_id"],))
        if t is not None and t["disabled"]:
            raise AuthError(403, "tenant_disabled", "tenant disabled")
    return Principal("user", row["principal"], row["tenant_id"], tuple(loads(row["roles"], [])),
                     loads(row["attrs"], {}), row["token_id"])
