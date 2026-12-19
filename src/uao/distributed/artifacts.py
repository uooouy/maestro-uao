"""Task/workflow artifacts: content-addressed private blob store + tenant-scoped metadata (UAO-X04-001, ADR-0029).

Design (single control-plane host; see ADR-0029 for limits):
- Blobs live under ``Config.artifact_dir`` (mode 0700), one directory per tenant (hashed name), addressed by the
  SHA-256 of the content. Writes are atomic (temp file + fsync + rename) and idempotent (per-tenant dedup).
- The digest is verified on write (optional client-declared digest) and again on every read.
- Metadata and provenance are stored in the ``artifacts`` table in the same transaction as the audit record.
- The tenant quota is checked before the blob is written and again inside the insert transaction under a
  per-tenant lock (PostgreSQL advisory xact lock; SQLite ``BEGIN IMMEDIATE``), so a 429 rejection never leaves
  an unaccounted blob behind: a blob written by an upload that then fails is removed under the same lock, but
  only while no metadata row references it (a concurrent deduplicated upload re-creates it inside the lock).
- Users upload with ``artifact.write``; a node may upload only for a task it currently leases (fenced by epoch).
- Downloads are always served as ``application/octet-stream`` attachments with a sandbox CSP, so a stored HTML/SVG
  artifact can never execute in the control-plane (admin console) origin.
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import tempfile
import time
import uuid
from typing import Any

from . import audit
from .auth import AuthError, Principal, require, scope_tenant
from .db import Database
from .secrets import redact

log = logging.getLogger("uao.artifacts")

# fullmatch (not $) everywhere: "$" also matches just before a trailing newline, which would let
# "x.txt\n" / "text/plain\n" through into download response headers.
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,199}")
MEDIA_RE = re.compile(r"[a-z0-9][a-z0-9.+-]{0,49}/[a-z0-9][a-z0-9.+-]{0,49}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_TENANT_QUOTA = 1024 * 1024 * 1024


class ArtifactError(AuthError):
    """Carries an HTTP status (mapped by the control plane like AuthError)."""


def _check_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.fullmatch(name) or ".." in name:
        raise ArtifactError(400, "invalid_name", "artifact name must match [A-Za-z0-9._ -], 1-200 chars, no '..'")
    return name


def _check_media(mt: str | None) -> str:
    mt = (mt or "application/octet-stream").lower()
    if not MEDIA_RE.fullmatch(mt):
        raise ArtifactError(400, "invalid_media_type", "invalid media type")
    return mt


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class ArtifactStore:
    def __init__(self, root: str, *, max_bytes: int = DEFAULT_MAX_BYTES):
        self.root = os.path.abspath(root)
        self.max_bytes = int(max_bytes)
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        os.chmod(self.root, 0o700)
        try:  # make the root directory entry itself durable; best-effort (parent may not allow fsync)
            _fsync_dir(os.path.dirname(self.root) or ".")
        except OSError as e:  # logged, not silent (README: every failure is logged); type only,
            # never exception text, which could carry paths or other sensitive detail
            log.warning("artifact store root fsync failed (%s); continuing best-effort", type(e).__name__)

    def _tdir(self, tenant: str) -> str:
        return os.path.join(self.root, hashlib.sha256(tenant.encode()).hexdigest()[:32])

    def path(self, tenant: str, sha: str) -> str:
        if not SHA_RE.fullmatch(sha):
            raise ArtifactError(400, "invalid_digest", "invalid sha256")
        return os.path.join(self._tdir(tenant), sha[:2], sha)

    def validate(self, data: bytes, expected_sha: str | None = None) -> tuple[str, int]:
        """Size/digest checks without writing; return (sha256, size). Lets callers check quota before put()."""
        if len(data) > self.max_bytes:
            raise ArtifactError(413, "payload_too_large", f"artifact exceeds {self.max_bytes} bytes")
        sha = hashlib.sha256(data).hexdigest()
        if expected_sha is not None and expected_sha.lower() != sha:
            raise ArtifactError(422, "digest_mismatch", "content does not match the declared sha256")
        return sha, len(data)

    def put(self, tenant: str, data: bytes, expected_sha: str | None = None) -> tuple[str, int, bool]:
        """Store bytes; return (sha256, size, deduplicated)."""
        sha, _ = self.validate(data, expected_sha)
        final = self.path(tenant, sha)
        if os.path.exists(final) and self._digest_file(final) == sha:
            return sha, len(data), True
        d = os.path.dirname(final)
        os.makedirs(d, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, final)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        # fsync the shard dir (blob entry), the tenant dir (shard entry) and the root (tenant entry),
        # so a crash cannot resurrect metadata pointing at a blob whose directory entries were lost.
        _fsync_dir(d)
        _fsync_dir(os.path.dirname(d))
        _fsync_dir(self.root)
        return sha, len(data), False

    def discard(self, tenant: str, sha: str) -> None:
        """Remove a blob. Callers must hold the tenant quota lock and have verified it is unreferenced."""
        p = self.path(tenant, sha)
        try:
            os.unlink(p)
        except FileNotFoundError:
            return
        _fsync_dir(os.path.dirname(p))

    @staticmethod
    def _digest_file(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                h.update(chunk)
        return h.hexdigest()

    def get(self, tenant: str, sha: str) -> bytes:
        p = self.path(tenant, sha)
        try:
            with open(p, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            raise ArtifactError(409, "artifact_unavailable", "artifact content is not present in this store")
        if hashlib.sha256(data).hexdigest() != sha:
            raise ArtifactError(500, "artifact_integrity_failed", "stored artifact failed integrity verification")
        return data


def _view(r: dict) -> dict:
    out = {k: r[k] for k in ("artifact_id", "tenant_id", "workflow_id", "task_id", "name", "sha256", "size",
                             "media_type", "created_at", "created_by")}
    from .db import loads
    out["provenance"] = loads(r.get("provenance"), {}) if r.get("provenance") else {}
    return redact(out)


def _row(r: dict) -> dict:
    r = dict(r)
    r["artifact_id"] = r.pop("id")
    return r


def _lock_tenant(db: Database, c: Any, tenant: str) -> None:
    """Serialize quota check + metadata insert per tenant inside the caller's transaction.

    PostgreSQL: transaction-scoped advisory lock keyed by tenant (released at commit/rollback), so two
    concurrent uploads for one tenant cannot both pass the SUM(size) quota check. SQLite needs nothing
    extra: db.tx() takes BEGIN IMMEDIATE, which already serializes all writers. Lock order is always
    tenant lock -> task row (lease fencing) -> audit_head, and no other path takes the tenant lock, so
    this cannot deadlock against lease/audit locking.
    """
    if db.dialect == "postgresql":
        c.execute("SELECT pg_advisory_xact_lock(hashtextextended(?, 424243))",
                  (f"uao-artifact-quota:{tenant}",))


def _check_quota(c: Any, tenant: str, size: int, quota: int) -> None:
    used = c.execute("SELECT COALESCE(SUM(size),0) FROM artifacts WHERE tenant_id=?", (tenant,)).scalar() or 0
    if int(used) + size > quota:
        raise ArtifactError(429, "artifact_quota_exceeded", "tenant artifact storage quota exceeded")


def _precheck_quota(db: Database, tenant: str, size: int, quota: int) -> None:
    """Advisory quota check before any blob is written, so a deterministic 429 leaves nothing on disk.

    Not authoritative under concurrency (that is _check_quota under _lock_tenant in the insert
    transaction); it exists so repeated over-quota uploads cannot accumulate unaccounted blobs.
    """
    rows = db.query("SELECT COALESCE(SUM(size),0) AS used FROM artifacts WHERE tenant_id=?", (tenant,))
    if int(rows[0]["used"] or 0) + size > quota:
        raise ArtifactError(429, "artifact_quota_exceeded", "tenant artifact storage quota exceeded")


def _discard_orphan(db: Database, store: ArtifactStore, tenant: str, sha: str) -> None:
    """Best-effort removal of a blob whose upload failed after put() (quota race, lost lease, DB error).

    Runs under the tenant lock and deletes only if no metadata row for this tenant references the blob,
    so a referenced (deduplicated) blob is never removed. A concurrent upload of the same content that
    already deduplicated against this blob re-creates it inside the lock before inserting (see _insert),
    so deleting here cannot strand its metadata. Failures are logged as a warning and not raised: the original error matters more,
    and a leftover orphan is the previously declared no-GC limit, not a quota bypass.
    """
    try:
        with db.tx() as c:
            _lock_tenant(db, c, tenant)
            ref = c.execute("SELECT 1 FROM artifacts WHERE tenant_id=? AND sha256=? LIMIT 1",
                            (tenant, sha)).one()
            if ref is None:
                store.discard(tenant, sha)
    except Exception as e:  # logged, not silent; type only -- exception text is not trusted
        log.warning("orphan artifact cleanup failed (%s); blob may remain unreferenced", type(e).__name__)


def _insert(db: Database, store: ArtifactStore, c: Any, *, tenant: str, workflow_id: str | None,
            task_id: str | None, name: str, media: str, sha: str, size: int, data: bytes, actor: str,
            prov: dict, quota: int) -> dict:
    """Insert metadata + audit. Caller must already hold the tenant lock (see _lock_tenant)."""
    from .db import dumps
    _check_quota(c, tenant, size, quota)
    if not os.path.exists(store.path(tenant, sha)):
        # A concurrent rejected upload removed this (then-unreferenced) blob after our put() deduplicated
        # against it; re-create it now, inside the lock and after the quota check, so the row we are
        # about to insert never points at a missing blob and a quota rejection writes nothing.
        store.put(tenant, data)
    aid = "art_" + uuid.uuid4().hex
    now = time.time()
    c.execute("INSERT INTO artifacts(id, tenant_id, workflow_id, task_id, name, sha256, size, media_type, location,"
              " created_at, created_by, provenance) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
              (aid, tenant, workflow_id, task_id, name, sha, size, media, "local:" + sha, now, actor, dumps(prov)))
    audit.append(c, actor=actor, action="artifact.create", tenant_id=tenant, target=aid,
                 detail={"sha256": sha, "size": size, "workflow_id": workflow_id, "task_id": task_id,
                         "source": prov.get("source")}, for_update=db.for_update())
    return {"artifact_id": aid, "tenant_id": tenant, "workflow_id": workflow_id, "task_id": task_id, "name": name,
            "sha256": sha, "size": size, "media_type": media, "created_at": now, "created_by": actor,
            "provenance": prov}


def upload(db: Database, store: ArtifactStore | None, p: Principal, data: bytes, *, name: str,
           media_type: str | None = None, workflow_id: str | None = None, tenant_id: str | None = None,
           expected_sha: str | None = None, quota: int = DEFAULT_TENANT_QUOTA) -> dict:
    if store is None:
        raise ArtifactError(503, "artifacts_not_configured", "control plane has no artifact store")
    if p.kind != "user":
        raise ArtifactError(403, "forbidden", "nodes upload artifacts through their task lease")
    tenant = scope_tenant(p, tenant_id)
    require(p, "artifact.write", tenant)
    name, media = _check_name(name), _check_media(media_type)
    if workflow_id is not None:
        w = db.query("SELECT tenant_id FROM workflows WHERE workflow_id=?", (workflow_id,))
        if not w or w[0]["tenant_id"] != tenant:
            raise ArtifactError(404, "not_found", "not found")
    sha, size = store.validate(data, expected_sha)  # 413/422 before quota, as before; nothing written yet
    _precheck_quota(db, tenant, size, quota)  # 429 before put(): repeated rejections leave no blobs
    _, _, dedup = store.put(tenant, data, expected_sha)
    prov = {"source": "upload", "actor_kind": "user", "actor": p.id, "token_id": p.token_id,
            "recorded_at": time.time(), "deduplicated": dedup}
    try:
        with db.tx() as c:
            _lock_tenant(db, c, tenant)
            return _insert(db, store, c, tenant=tenant, workflow_id=workflow_id, task_id=None, name=name,
                           media=media, sha=sha, size=size, data=data, actor=f"user:{p.id}", prov=prov,
                           quota=quota)
    except BaseException:
        _discard_orphan(db, store, tenant, sha)
        raise


def upload_for_task(db: Database, svc: Any, store: ArtifactStore | None, p: Principal, task_id: str, epoch: int,
                    data: bytes, *, name: str, media_type: str | None = None, expected_sha: str | None = None,
                    quota: int = DEFAULT_TENANT_QUOTA) -> dict:
    """Node upload: fenced by the current lease (owner + epoch + RUNNING), checked before and after the write."""
    if store is None:
        raise ArtifactError(503, "artifacts_not_configured", "control plane has no artifact store")
    name, media = _check_name(name), _check_media(media_type)
    with db.tx() as c:
        t = svc._lease_row(c, p, task_id, epoch, ("RUNNING",))
    tenant = t["tenant_id"]
    sha, size = store.validate(data, expected_sha)
    _precheck_quota(db, tenant, size, quota)
    _, _, dedup = store.put(tenant, data, expected_sha)
    try:
        with db.tx() as c:
            _lock_tenant(db, c, tenant)  # before the lease row: consistent lock order (see _lock_tenant)
            t = svc._lease_row(c, p, task_id, epoch, ("RUNNING",))
            prov = {"source": "task", "actor_kind": "node", "node_id": p.id, "task_id": task_id,
                    "workflow_id": t["workflow_id"], "lease_epoch": int(epoch), "attempt": int(t["attempts"]) + 1,
                    "kind": t["kind"], "recorded_at": time.time(), "deduplicated": dedup}
            return _insert(db, store, c, tenant=tenant, workflow_id=t["workflow_id"], task_id=task_id, name=name,
                           media=media, sha=sha, size=size, data=data, actor=f"node:{p.id}", prov=prov, quota=quota)
    except BaseException:
        _discard_orphan(db, store, tenant, sha)
        raise


def _get_row(db: Database, p: Principal, artifact_id: str) -> dict:
    if p.kind != "user":
        raise ArtifactError(403, "forbidden", "missing permission artifact.read")
    rows = db.query("SELECT * FROM artifacts WHERE id=?", (artifact_id,))
    if not rows:
        require(p, "artifact.read")
        raise ArtifactError(404, "not_found", "not found")
    r = _row(rows[0])
    require(p, "artifact.read", r["tenant_id"])
    return r


def get(db: Database, p: Principal, artifact_id: str) -> dict:
    return _view(_get_row(db, p, artifact_id))


def content(db: Database, store: ArtifactStore | None, p: Principal, artifact_id: str) -> tuple[bytes, dict]:
    if store is None:
        raise ArtifactError(503, "artifacts_not_configured", "control plane has no artifact store")
    r = _get_row(db, p, artifact_id)
    try:
        data = store.get(r["tenant_id"], r["sha256"])
    except ArtifactError as e:
        if e.code == "artifact_integrity_failed":
            audit.record(db, actor="system", action="artifact.integrity_failed", tenant_id=r["tenant_id"],
                         target=artifact_id, detail={"sha256": r["sha256"]})
        raise
    headers = {"Content-Disposition": f'attachment; filename="{r["name"]}"', "X-UAO-SHA256": r["sha256"],
               "X-UAO-Media-Type": r["media_type"], "X-Content-Type-Options": "nosniff",
               "Content-Security-Policy": "sandbox; default-src 'none'", "Cache-Control": "no-store"}
    return data, headers


def list_artifacts(db: Database, p: Principal, *, workflow_id: str | None = None, task_id: str | None = None,
                   tenant_id: str | None = None, limit: int = 100) -> dict:
    if p.kind != "user":
        raise ArtifactError(403, "forbidden", "missing permission artifact.read")
    tenant = scope_tenant(p, tenant_id)
    require(p, "artifact.read", tenant)
    limit = max(1, min(int(limit), 500))
    sql, args = "SELECT * FROM artifacts WHERE tenant_id=?", [tenant]
    if workflow_id:
        sql += " AND workflow_id=?"
        args.append(workflow_id)
    if task_id:
        sql += " AND task_id=?"
        args.append(task_id)
    sql += " ORDER BY created_at DESC LIMIT ?"
    args.append(limit)
    return {"artifacts": [_view(_row(r)) for r in db.query(sql, tuple(args))]}
