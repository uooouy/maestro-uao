"""Artifacts API: content-addressed store, provenance, fencing, authz, integrity (UAO-X04-001, B-6D-DATA, ADR-0029)."""
import hashlib
import os
import stat
import urllib.request

import pytest

from uao.distributed import artifacts
from uao.distributed.db import Database
from uao.distributed.harness import LocalCluster, wait_for
from uao.distributed.http import Client, HTTPError
from uao.distributed.service import Config


def _cfg(tmp_path, **kw):
    return Config(partitions=4, partition_ttl=2.0, node_ttl=4.0, retry_base_s=0.05, allow_private_webhooks=True,
                  outbox_backoff_s=0.02, artifact_dir=str(tmp_path / "artifacts"), **kw)


@pytest.fixture
def acl(dsn, tmp_path):
    c = LocalCluster(dsn, str(tmp_path), config=_cfg(tmp_path))
    yield c
    c.close()


def up(client, data, **q):
    from urllib.parse import urlencode
    return client.request("POST", "/v1/artifacts?" + urlencode(q), raw=data)


def wf(*tasks):
    return {"name": "wf", "tasks": list(tasks)}


def test_upload_list_get_download_roundtrip_with_provenance_and_audit(acl, tmp_path):
    sub = acl.token("acme", ["submitter"])
    view = acl.token("acme", ["viewer"])
    data = b"line-3 report\n" * 100
    a = up(sub, data, name="report.txt", media_type="text/plain")
    assert a["sha256"] == hashlib.sha256(data).hexdigest() and a["size"] == len(data)
    assert a["provenance"]["source"] == "upload" and a["provenance"]["actor_kind"] == "user"
    assert view.get(f"/v1/artifacts/{a['artifact_id']}")["sha256"] == a["sha256"]
    assert view.request("GET", f"/v1/artifacts/{a['artifact_id']}/content") == data
    assert [x["artifact_id"] for x in view.get("/v1/artifacts")["artifacts"]] == [a["artifact_id"]]
    # private on-disk layout: 0700 root, 0600 blob, content-addressed path
    root = tmp_path / "artifacts"
    assert stat.S_IMODE(os.stat(root).st_mode) == 0o700
    blobs = [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
    assert len(blobs) == 1 and blobs[0].endswith(a["sha256"]) and stat.S_IMODE(os.stat(blobs[0]).st_mode) == 0o600
    # dedup: same bytes => one blob, two metadata rows
    b = up(sub, data, name="copy.txt")
    assert b["provenance"]["deduplicated"] is True
    assert len([1 for _, _, fs in os.walk(root) for f in fs]) == 1
    rows = Database(acl.dsn).query("SELECT target, actor FROM audit WHERE action=?", ("artifact.create",))
    assert {r["target"] for r in rows} == {a["artifact_id"], b["artifact_id"]}
    assert all(r["actor"].startswith("user:") for r in rows)


def test_download_is_attachment_only_with_sandbox_csp(acl):
    sub = acl.token("acme", ["submitter"])
    a = up(sub, b"<script>alert(1)</script>", name="x.html", media_type="text/html")
    tok = sub.token
    req = urllib.request.Request(acl.urls[0] + f"/v1/artifacts/{a['artifact_id']}/content",
                                 headers={"Authorization": f"Bearer {tok}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.headers["Content-Type"] == "application/octet-stream"
        assert r.headers["Content-Disposition"].startswith("attachment;")
        assert "sandbox" in r.headers["Content-Security-Policy"]
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert r.headers["X-UAO-Media-Type"] == "text/html" and r.headers["X-UAO-SHA256"] == a["sha256"]


def test_authorization_negative_paths(acl):
    sub = acl.token("acme", ["submitter"])
    view = acl.token("acme", ["viewer"])
    appr = acl.token("acme", ["approver"])
    other = acl.token("globex", ["tenant_admin"])
    a = up(sub, b"secret plan", name="plan.txt")
    for client, path in ((view, None), (appr, None)):
        with pytest.raises(HTTPError) as e:
            up(client, b"x", name="y.txt")
        assert e.value.status == 403
    with pytest.raises(HTTPError) as e:  # approver lacks artifact.read
        appr.get(f"/v1/artifacts/{a['artifact_id']}")
    assert e.value.status == 403
    for path in (f"/v1/artifacts/{a['artifact_id']}", f"/v1/artifacts/{a['artifact_id']}/content"):
        with pytest.raises(HTTPError) as e:  # cross-tenant: indistinguishable from absent
            other.request("GET", path)
        assert e.value.status == 404
    assert other.get("/v1/artifacts")["artifacts"] == []
    with pytest.raises(HTTPError) as e:
        up(sub, b"x", name="y.txt", tenant_id="globex")
    assert e.value.status == 403
    with pytest.raises(HTTPError) as e:  # unauthenticated
        Client(acl.urls).get(f"/v1/artifacts/{a['artifact_id']}")
    assert e.value.status == 401
    # a node token cannot use the user endpoints
    tok = acl.enrollment("acme")
    node = Client(acl.urls).post("/v1/nodes/enroll", {"enrollment_token": tok, "capabilities": ["echo"]})
    nc = Client(acl.urls, node["node_token"])
    for fn in (lambda: up(nc, b"x", name="n.txt"), lambda: nc.get(f"/v1/artifacts/{a['artifact_id']}"),
               lambda: nc.get("/v1/artifacts")):
        with pytest.raises(HTTPError) as e:
            fn()
        assert e.value.status == 403
    # workflow_id must belong to the caller's tenant
    gw = other.post("/v1/workflows", wf({"name": "a", "capability": "echo"}))
    with pytest.raises(HTTPError) as e:
        up(sub, b"x", name="y.txt", workflow_id=gw["workflow_id"])
    assert e.value.status == 404


def test_input_validation_and_declared_digest(acl):
    sub = acl.token("acme", ["submitter"])
    for name in ("", "../etc/passwd", "a/b", "x\"y", "..hidden"):
        with pytest.raises(HTTPError) as e:
            up(sub, b"x", name=name)
        assert e.value.status == 400, name
    with pytest.raises(HTTPError) as e:
        up(sub, b"x", name="ok.txt", media_type="text/html; charset=utf-8\r\nX: y")
    assert e.value.status == 400
    with pytest.raises(HTTPError) as e:
        sub.request("POST", "/v1/artifacts?name=ok.txt", raw=b"abc", headers={"X-UAO-SHA256": "0" * 64})
    assert e.value.status == 422
    ok = sub.request("POST", "/v1/artifacts?name=ok.txt", raw=b"abc",
                     headers={"X-UAO-SHA256": hashlib.sha256(b"abc").hexdigest()})
    assert ok["size"] == 3


def test_size_limit_and_tenant_quota(dsn, tmp_path):
    cl = LocalCluster(dsn, str(tmp_path), config=_cfg(tmp_path, artifact_max_bytes=1000,
                                                       artifact_tenant_quota_bytes=2500))
    try:
        sub = cl.token("acme", ["submitter"])
        with pytest.raises(HTTPError) as e:
            up(sub, b"x" * 1001, name="big.bin")
        assert e.value.status == 413
        up(sub, b"a" * 1000, name="1.bin")
        up(sub, b"b" * 1000, name="2.bin")
        with pytest.raises(HTTPError) as e:
            up(sub, b"c" * 1000, name="3.bin")
        assert e.value.status == 429
        assert cl.token("globex", ["submitter"]) and up(cl.token("globex", ["submitter"]), b"c" * 1000,
                                                        name="3.bin")["size"] == 1000  # quota is per tenant
        assert len(sub.get("/v1/artifacts")["artifacts"]) == 2
    finally:
        cl.close()


def test_store_not_configured_fails_closed(cluster):
    sub = cluster.token("acme", ["submitter"])
    with pytest.raises(HTTPError) as e:
        up(sub, b"x", name="a.txt")
    assert e.value.status == 503 and e.value.code == "artifacts_not_configured"


def test_integrity_failure_on_read_is_detected_and_audited(acl, tmp_path):
    sub = acl.token("acme", ["submitter"])
    a = up(sub, b"original bytes", name="a.bin")
    blob = [os.path.join(d, f) for d, _, fs in os.walk(tmp_path / "artifacts") for f in fs][0]
    os.chmod(blob, 0o600)
    with open(blob, "wb") as f:
        f.write(b"tampered bytes")
    with pytest.raises(HTTPError) as e:
        sub.request("GET", f"/v1/artifacts/{a['artifact_id']}/content")
    assert e.value.status == 500 and e.value.code == "artifact_integrity_failed"
    db = Database(acl.dsn)
    rows = db.query("SELECT action, target FROM audit WHERE action='artifact.integrity_failed'")
    assert rows and rows[0]["target"] == a["artifact_id"]
    os.unlink(blob)
    with pytest.raises(HTTPError) as e:
        sub.request("GET", f"/v1/artifacts/{a['artifact_id']}/content")
    assert e.value.status == 409 and e.value.code == "artifact_unavailable"


def test_node_upload_is_fenced_by_current_lease(acl):
    from urllib.parse import urlencode
    sub = acl.token("acme", ["submitter"])
    tok = acl.enrollment("acme")
    node = Client(acl.urls).post("/v1/nodes/enroll", {"enrollment_token": tok, "capabilities": ["echo"]})
    nc = Client(acl.urls, node["node_token"])
    tok2 = acl.enrollment("acme")
    intruder = Client(acl.urls, Client(acl.urls).post("/v1/nodes/enroll", {"enrollment_token": tok2,
                                                                            "capabilities": ["echo"]})["node_token"])
    r = sub.post("/v1/workflows", wf({"name": "a", "capability": "echo", "timeout_s": 30}))
    leased = wait_for(lambda: nc.post("/v1/nodes/lease", {"wait_s": 1})["tasks"], 10)[0]
    tid, ep = leased["task_id"], leased["lease_epoch"]

    def nup(client, epoch, data=b"result", name="out.txt"):
        return client.request("POST", f"/v1/tasks/{tid}/artifacts?" + urlencode({"lease_epoch": epoch,
                                                                                  "name": name}), raw=data)
    a = nup(nc, ep)
    assert a["task_id"] == tid and a["workflow_id"] == r["workflow_id"]
    assert a["provenance"]["node_id"] == node["node_id"] and a["provenance"]["lease_epoch"] == ep
    assert a["created_by"] == f"node:{node['node_id']}"
    for client, epoch in ((nc, ep + 1), (nc, ep - 1), (intruder, ep)):
        with pytest.raises(HTTPError) as e:
            nup(client, epoch, data=b"forged")
        assert e.value.status == 409
    with pytest.raises(HTTPError) as e:  # users cannot use the node path
        nup(sub, ep)
    assert e.value.status == 403
    nc.post(f"/v1/tasks/{tid}/complete", {"lease_epoch": ep, "output": {"artifact": a["artifact_id"]}})
    with pytest.raises(HTTPError) as e:  # after completion the lease is gone
        nup(nc, ep, data=b"late")
    assert e.value.status == 409
    arts = sub.get(f"/v1/artifacts?workflow_id={r['workflow_id']}")["artifacts"]
    assert [x["artifact_id"] for x in arts] == [a["artifact_id"]]  # forged/late uploads left no metadata


def test_worker_handler_uploads_artifact_end_to_end(acl):
    sub = acl.token("acme", ["submitter"])
    acl.worker("acme", ["artifact.write"])
    r = sub.post("/v1/workflows", wf({"name": "w", "capability": "artifact.write",
                                      "input": {"name": "summary.md", "content": "# done\n", "media_type": "text/markdown"}}))
    w = acl.wait_workflow(sub, r["workflow_id"])
    assert w["status"] == "SUCCEEDED", w
    out = w["tasks"][0]["output"]
    meta = sub.get(f"/v1/artifacts/{out['artifact_id']}")
    assert meta["media_type"] == "text/markdown" and meta["task_id"] == w["tasks"][0]["task_id"]
    assert sub.request("GET", f"/v1/artifacts/{out['artifact_id']}/content") == b"# done\n"
    assert out["sha256"] == hashlib.sha256(b"# done\n").hexdigest()


def test_store_unit_atomic_write_and_digest(tmp_path):
    s = artifacts.ArtifactStore(str(tmp_path / "s"), max_bytes=10)
    sha, n, dedup = s.put("t1", b"hello")
    assert (n, dedup) == (5, False) and s.get("t1", sha) == b"hello"
    assert s.put("t1", b"hello")[2] is True
    assert s.path("t1", sha) != s.path("t2", sha)  # tenants never share blob paths
    with pytest.raises(artifacts.ArtifactError):
        s.get("t2", sha)
    with pytest.raises(artifacts.ArtifactError):
        s.path("t1", "../../etc/passwd")
    assert not [f for _, _, fs in os.walk(tmp_path) for f in fs if f.startswith(".tmp-")]


def _blobs(root):
    return [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]


def test_quota_rejections_leave_no_unaccounted_blobs(dsn, tmp_path):
    """Repeated distinct 429s must not fill the disk; a referenced dedup blob must never be deleted."""
    cl = LocalCluster(dsn, str(tmp_path), config=_cfg(tmp_path, artifact_max_bytes=1000,
                                                       artifact_tenant_quota_bytes=2500))
    try:
        sub = cl.token("acme", ["submitter"])
        a = up(sub, b"a" * 1000, name="1.bin")
        up(sub, b"b" * 1000, name="2.bin")
        root = tmp_path / "artifacts"
        assert len(_blobs(root)) == 2
        for i in range(5):  # distinct contents, each over quota: no new blob may appear
            with pytest.raises(HTTPError) as e:
                up(sub, bytes([ord("c") + i]) * 1000, name=f"over-{i}.bin")
            assert e.value.status == 429
            assert len(_blobs(root)) == 2
        assert sum(os.path.getsize(b) for b in _blobs(root)) == 2000
        with pytest.raises(HTTPError) as e:  # same content as a referenced artifact: still 429 (row counts)
            up(sub, b"a" * 1000, name="again.bin")
        assert e.value.status == 429
        assert sub.request("GET", f"/v1/artifacts/{a['artifact_id']}/content") == b"a" * 1000  # blob intact
        assert len(sub.get("/v1/artifacts")["artifacts"]) == 2
    finally:
        cl.close()


def test_concurrent_uploads_cannot_exceed_quota_or_strand_dedup_blob(dsn, tmp_path):
    """Quota race: exactly the uploads that fit succeed; losers leave no blob, winners' blobs stay readable.

    Runs on SQLite locally (BEGIN IMMEDIATE) and on PostgreSQL in CI (tenant advisory xact lock).
    """
    import threading

    from uao.distributed.auth import Principal
    from uao.distributed.migrations import migrate

    migrate(Database(dsn), partitions=2)
    store = artifacts.ArtifactStore(str(tmp_path / "store"))
    p = Principal("user", "u1", "acme", ("submitter",))

    def race(payloads, quota):
        barrier = threading.Barrier(len(payloads))
        results = []

        def one(i, data):
            barrier.wait(timeout=10)
            try:
                results.append(("ok", artifacts.upload(Database(dsn), store, p, data,
                                                       name=f"r{i}.bin", quota=quota)))
            except artifacts.ArtifactError as e:
                results.append((e.status, None))

        threads = [threading.Thread(target=one, args=(i, d)) for i, d in enumerate(payloads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert all(not t.is_alive() for t in threads)
        return results

    # distinct contents, quota fits exactly one: one winner, the rest 429, exactly one blob on disk
    results = race([bytes([65 + i]) * 600 for i in range(6)], quota=1000)
    assert sorted(str(r[0]) for r in results) == ["429"] * 5 + ["ok"]
    assert len(_blobs(tmp_path / "store")) == 1
    winner = [r[1] for r in results if r[0] == "ok"][0]
    assert hashlib.sha256(store.get("acme", winner["sha256"])).hexdigest() == winner["sha256"]
    rows = Database(dsn).query("SELECT COALESCE(SUM(size),0) AS used FROM artifacts WHERE tenant_id='acme'")
    assert rows[0]["used"] == 600

    # same content concurrently, quota fits one more row: losers' cleanup must not delete the shared blob
    results = race([b"z" * 400] * 4, quota=1000)
    assert sorted(str(r[0]) for r in results) == ["429"] * 3 + ["ok"]
    assert store.get("acme", hashlib.sha256(b"z" * 400).hexdigest()) == b"z" * 400
    rows = Database(dsn).query("SELECT COALESCE(SUM(size),0) AS used FROM artifacts WHERE tenant_id='acme'")
    assert rows[0]["used"] == 1000


def test_newline_in_name_or_media_type_is_rejected(acl):
    """fullmatch, not $: a trailing newline must not reach metadata or download headers."""
    sub = acl.token("acme", ["submitter"])
    for q in ({"name": "x.txt\n"}, {"name": "x.txt\r\n"}, {"name": "ok.txt", "media_type": "text/plain\n"},
              {"name": "ok.txt", "media_type": "text/plain\r\nX-Injected: 1"}):
        with pytest.raises(HTTPError) as e:
            up(sub, b"x", **q)
        assert e.value.status == 400, q
    assert sub.get("/v1/artifacts")["artifacts"] == []  # nothing stored, so no download can carry it
    with pytest.raises(artifacts.ArtifactError):
        artifacts._check_name("x.txt\n")
    with pytest.raises(artifacts.ArtifactError):
        artifacts._check_media("text/plain\n")


def test_wrong_content_type_is_415_not_empty_artifact(acl):
    sub = acl.token("acme", ["submitter"])
    for ctype, data in (("text/plain", b"hello"), ("application/json", b"{}"), ("text/html", b"<b>x</b>")):
        with pytest.raises(HTTPError) as e:
            sub.request("POST", "/v1/artifacts?name=x.bin", raw=data, headers={"Content-Type": ctype})
        assert e.value.status == 415 and e.value.code == "unsupported_media_type", ctype
    with pytest.raises(HTTPError) as e:  # node route too (415 before lease fencing)
        sub.request("POST", "/v1/tasks/t1/artifacts?lease_epoch=1&name=x.bin", raw=b"hello",
                    headers={"Content-Type": "text/plain"})
    assert e.value.status == 415
    with pytest.raises(HTTPError) as e:  # authentication still comes first
        Client(acl.urls).request("POST", "/v1/artifacts?name=x.bin", raw=b"hello",
                                 headers={"Content-Type": "text/plain"})
    assert e.value.status == 401
    assert sub.get("/v1/artifacts")["artifacts"] == []
    ok = up(sub, b"", name="empty.bin")  # a genuinely empty octet-stream upload is still allowed
    assert ok["size"] == 0


# ------------------------------------------------- revealed-value upload guard (review 3.2)
_REVEALED = "revealed-test-value-9f8e7d6c5b4a3210"


def _ctx_with_revealed():
    from uao.distributed.handlers import TaskContext
    ctx = TaskContext({"idempotency_key": "k1", "task_id": "t1", "lease_epoch": 3, "input": {}})
    ctx.revealed.add(_REVEALED)
    return ctx


def test_put_artifact_rejects_revealed_value_raw_and_encoded():
    import base64

    from uao.distributed.handlers import HandlerError
    raw = _REVEALED.encode()
    payloads = [
        b"prefix " + raw + b" suffix",                                  # raw
        base64.b64encode(raw),                                          # base64
        base64.urlsafe_b64encode(raw).rstrip(b"="),                     # urlsafe, unpadded
        base64.b64encode(b"xx" + raw + b"yy"),                          # base64, shifted alignment
        raw.hex().encode(),                                             # hex
        raw.hex().upper().encode(),                                     # hex upper
        b"data: " + base64.b64encode(raw) + b"\n",                      # embedded base64 token
    ]
    for data in payloads:
        ctx = _ctx_with_revealed()
        calls = []
        ctx.artifact_cb = lambda *a: calls.append(a) or {"artifact_id": "art_x"}
        with pytest.raises(HandlerError) as e:
            ctx.put_artifact("out.bin", data)
        assert e.value.retryable is False and e.value.category == "permanent"
        assert _REVEALED not in str(e.value) and data.decode(errors="ignore") not in str(e.value)
        assert calls == []  # nothing was handed to the upload path / control plane
    # the name travels to the control plane too: a revealed value there is rejected as well
    ctx = _ctx_with_revealed()
    calls = []
    ctx.artifact_cb = lambda *a: calls.append(a) or {}
    with pytest.raises(HandlerError):
        ctx.put_artifact(_REVEALED + ".txt", b"clean")
    assert calls == []


def test_put_artifact_clean_upload_still_works():
    import base64
    ctx = _ctx_with_revealed()
    seen = []
    ctx.artifact_cb = lambda c, name, data, mt: seen.append((name, data, mt)) or {"artifact_id": "art_ok"}
    out = ctx.put_artifact("report.txt", b"ordinary report " + base64.b64encode(b"unrelated bytes"),
                           "text/plain")
    assert out == {"artifact_id": "art_ok"} and seen[0][0] == "report.txt"
    # a context that revealed nothing is unaffected
    from uao.distributed.handlers import TaskContext
    plain = TaskContext({"idempotency_key": "k2", "input": {}})
    plain.artifact_cb = lambda c, name, data, mt: {"size": len(data)}
    assert plain.put_artifact("a.bin", b"anything") == {"size": 8}


def test_worker_put_artifact_rechecks_revealed_before_any_request():
    """Defence in depth: even bypassing TaskContext.put_artifact, Worker._put_artifact refuses
    before a single byte is sent to the control plane."""
    import base64

    from uao.distributed.handlers import HandlerError
    from uao.distributed.worker import Worker
    w = Worker.__new__(Worker)
    w.stats = {}
    requests = []

    class _Client:
        def request(self, *a, **kw):
            requests.append((a, kw))
            return {"artifact_id": "art_ok"}
    w.client = _Client()
    ctx = _ctx_with_revealed()
    for data in (b"x" + _REVEALED.encode(), base64.b64encode(_REVEALED.encode()),
                 _REVEALED.encode().hex().encode()):
        with pytest.raises(HandlerError) as e:
            w._put_artifact(ctx, "out.bin", data, "application/octet-stream")
        assert _REVEALED not in str(e.value)
    assert requests == [] and w.stats == {}
    assert w._put_artifact(ctx, "clean.txt", b"clean bytes", "text/plain") == {"artifact_id": "art_ok"}
    assert len(requests) == 1 and w.stats["artifacts_uploaded"] == 1


def test_revealed_value_never_reaches_artifact_store_or_control_plane(acl, tmp_path):
    """End to end: a handler that resolved a value cannot persist it as an artifact; the clean
    upload in the same task still succeeds and is the only artifact that exists."""
    import base64

    from uao.distributed.handlers import HandlerError
    value = _REVEALED

    def leaky(ctx):
        ctx.revealed.add(value)  # as ctx.secret() does in UAO-X09-006 (#20)
        rejected = 0
        for data in (value.encode(), base64.b64encode(value.encode())):
            try:
                ctx.put_artifact("leak.bin", data)
            except HandlerError:
                rejected += 1
        meta = ctx.put_artifact("clean.txt", b"clean report\n", "text/plain")
        return {"rejected": rejected, "artifact_id": meta["artifact_id"]}

    sub = acl.token("acme", ["submitter"])
    acl.worker("acme", ["leaky"], handlers={"leaky": leaky})
    r = sub.post("/v1/workflows", wf({"name": "w", "capability": "leaky", "timeout_s": 30}))
    w = acl.wait_workflow(sub, r["workflow_id"])
    assert w["status"] == "SUCCEEDED", w
    assert w["tasks"][0]["output"]["rejected"] == 2
    assert value not in str(w)
    arts = sub.get("/v1/artifacts")["artifacts"]
    assert [a["name"] for a in arts] == ["clean.txt"]  # no artifact was created for the leaks
    assert sub.request("GET", f"/v1/artifacts/{arts[0]['artifact_id']}/content") == b"clean report\n"
    # nothing on disk in the store and nothing in control-plane metadata/audit carries the value
    needles = [value.encode(), base64.b64encode(value.encode()), value.encode().hex().encode()]
    for blob in _blobs(tmp_path / "artifacts"):
        content = open(blob, "rb").read()
        assert all(n not in content for n in needles)
    db = Database(acl.dsn)
    for table in ("artifacts", "audit"):
        rows = db.query(f"SELECT * FROM {table}")
        assert all(value not in str(row) for row in rows), table
    assert len(db.query("SELECT id FROM artifacts")) == 1


def test_swallowed_artifact_failures_are_logged_without_leaking(caplog, tmp_path, monkeypatch):
    """_discard_orphan and the root fsync stay best-effort, but log a warning (review 3.2);
    the log line carries the failure type only, never exception text that could hold a value."""
    import logging

    class _BrokenDb:
        def tx(self):
            raise RuntimeError("boom " + _REVEALED)
    with caplog.at_level(logging.WARNING, logger="uao.artifacts"):
        artifacts._discard_orphan(_BrokenDb(), None, "acme", "0" * 64)  # must not raise
    assert "orphan" in caplog.text and "RuntimeError" in caplog.text
    assert _REVEALED not in caplog.text
    caplog.clear()

    def _bad_fsync(path):
        raise OSError("no fsync " + _REVEALED)
    monkeypatch.setattr(artifacts, "_fsync_dir", _bad_fsync)
    with caplog.at_level(logging.WARNING, logger="uao.artifacts"):
        store = artifacts.ArtifactStore(str(tmp_path / "s2"))  # must not raise
    assert store.root.endswith("s2")
    assert "fsync" in caplog.text and "OSError" in caplog.text
    assert _REVEALED not in caplog.text


def test_real_secret_from_provider_cannot_be_uploaded_as_artifact(acl, tmp_path):
    """Integration (#20 x #21 semantic union): a real SecretProvider policy on a private
    tmp dir resolves via ctx.secret() -- the producer of ctx.revealed -- and the artifact
    guard (its consumer) then refuses raw/base64 uploads and a direct-callback bypass,
    while a clean artifact in the same task succeeds. The value is generated per run and
    never committed; it must reach neither the store, the control plane, nor task output.
    """
    import base64
    import json
    import secrets as _secrets

    from uao.distributed.handlers import HandlerError

    value = "pw-" + _secrets.token_hex(16)
    sdir = tmp_path / "secrets"
    sdir.mkdir(mode=0o700)
    os.chmod(sdir, 0o700)
    secret_file = sdir / "db.txt"
    secret_file.write_text(value + "\n")
    os.chmod(secret_file, 0o600)
    policy = sdir / "policy.json"
    policy.write_text(json.dumps({"version": 1, "secrets": {
        "db": {"file": "db.txt", "tenants": ["acme"], "capabilities": ["secret_artifact"]}}}))
    os.chmod(policy, 0o600)

    def handler(ctx):
        v = ctx.secret("db_ref")  # real resolution; populates ctx.revealed
        assert v in ctx.revealed
        rejected = []
        for data in (v.encode(), base64.b64encode(v.encode())):
            try:
                ctx.put_artifact("leak.bin", data)
            except HandlerError as e:
                rejected.append((e.category, e.retryable, v in str(e)))
        try:  # bypassing TaskContext.put_artifact must not bypass Worker._put_artifact
            ctx.artifact_cb(ctx, "leak2.bin", v.encode(), "application/octet-stream")
        except HandlerError as e:
            rejected.append((e.category, e.retryable, v in str(e)))
        meta = ctx.put_artifact("clean.txt", b"clean report\n", "text/plain")
        return {"rejected": rejected, "artifact_id": meta["artifact_id"], "echo": v}

    sub = acl.token("acme", ["submitter"])
    w = acl.worker("acme", ["secret_artifact"], handlers={"secret_artifact": handler},
                   secrets_policy=str(policy))
    r = sub.post("/v1/workflows", wf({"name": "w", "capability": "secret_artifact", "timeout_s": 30,
                                      "input": {"db_ref": "secretref:db"}}))
    done = acl.wait_workflow(sub, r["workflow_id"])
    assert done["status"] == "SUCCEEDED", done
    out = done["tasks"][0]["output"]
    assert out["rejected"] == [["permanent", False, False]] * 3
    assert out["echo"] == "[REDACTED]"  # #20 scrubbing still applies to the same value
    assert value not in str(done)
    assert w.secrets.stats == {"granted": 1, "denied": 0, "unavailable": 0}
    assert w.stats["artifacts_uploaded"] == 1  # only the clean upload was ever sent
    arts = sub.get("/v1/artifacts")["artifacts"]
    assert [a["name"] for a in arts] == ["clean.txt"]
    assert arts[0]["artifact_id"] == out["artifact_id"]
    assert sub.request("GET", f"/v1/artifacts/{arts[0]['artifact_id']}/content") == b"clean report\n"
    needles = [value.encode(), base64.b64encode(value.encode()), value.encode().hex().encode()]
    for blob in _blobs(tmp_path / "artifacts"):
        content = open(blob, "rb").read()
        assert all(n not in content for n in needles)
    db = Database(acl.dsn)
    for table in ("artifacts", "audit"):
        rows = db.query(f"SELECT * FROM {table}")
        assert all(value not in str(row) for row in rows), table
    assert len(db.query("SELECT id FROM artifacts")) == 1
