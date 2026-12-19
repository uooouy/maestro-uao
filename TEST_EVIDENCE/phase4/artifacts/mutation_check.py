import subprocess
src = "src/uao/distributed/artifacts.py"
orig = open(src).read()
muts = {
    "no tenant check on get": [('    require(p, "artifact.read", r["tenant_id"])\n', '    require(p, "artifact.read")\n')],
    "no read digest verify": [("        if hashlib.sha256(data).hexdigest() != sha:", "        if False:")],
    "no CSP sandbox": [('"Content-Security-Policy": "sandbox; default-src \'none\'", ', "")],
    "attachment -> inline": [("attachment; filename=", "inline; filename=")],
    "no quota": [("    if int(used) + size > quota:", "    if False:")],
    "no lease fence": [('t = svc._lease_row(c, p, task_id, epoch, ("RUNNING",))',
                        't = c.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).one()')] * 2,
    "no name validation": [('    if not isinstance(name, str) or not NAME_RE.match(name) or ".." in name:', "    if not name:")],
    "node may use user upload": [('    if p.kind != "user":\n        raise ArtifactError(403, "forbidden", "nodes upload',
                                  '    if False:\n        raise ArtifactError(403, "forbidden", "nodes upload')],
    "no declared digest check": [("        if expected_sha is not None and expected_sha.lower() != sha:", "        if False:")],
}
try:
    for k, reps in muts.items():
        s = orig
        for a, b in reps:
            assert a in s, k
            s = s.replace(a, b, 1)
        open(src, "w").write(s)
        r = subprocess.run(["/work/venv/bin/python", "-m", "pytest", "-q", "-p", "no:cacheprovider",
                            "tests/distributed/test_artifacts.py"], capture_output=True, text=True)
        fails = [l.split("::")[1].split(" ")[0] for l in r.stdout.splitlines() if l.startswith("FAILED")]
        print(k, "->", "KILLED" if fails else "SURVIVED", fails, flush=True)
finally:
    open(src, "w").write(orig)
