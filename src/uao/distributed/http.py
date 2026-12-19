"""Small, dependency-free HTTP/JSON server and client with TLS/mTLS (B-11)."""
from __future__ import annotations

import json
import os
import random
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

MAX_BODY = 1024 * 1024
# application/octet-stream bodies (artifact uploads, ADR-0029) are not JSON-parsed and get their own limit.
MAX_RAW_BODY = int(os.environ.get("UAO_MAX_ARTIFACT_BYTES", str(8 * 1024 * 1024)))
RAW_TYPE = "application/octet-stream"
# Artifact upload routes (ADR-0029) take a raw body; a wrong Content-Type there must reach the handler
# (which answers 415 after authentication), not be JSON-parsed into a 400 or an empty upload.
RAW_UPLOAD_RE = re.compile(r"/v1/(?:artifacts|tasks/[^/]+/artifacts)")


def _reject_constant(name: str) -> Any:
    raise ValueError(f"non-JSON constant {name}")


class HTTPError(Exception):
    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(f"{status} {code}: {message}")
        self.status, self.code, self.message = status, code, message


class Request:
    def __init__(self, method: str, path: str, query: dict, headers: dict, body: Any, params: dict,
                 peer_cert: dict | None):
        self.method, self.path, self.query, self.headers = method, path, query, headers
        self.body, self.params, self.peer_cert = body, params, peer_cert
        self.raw: bytes = b""
        self.content_type: str = ""

    def q(self, name: str, default: str | None = None) -> str | None:
        v = self.query.get(name)
        return v[0] if v else default


Handler = Callable[[Request], Any]


class Router:
    def __init__(self) -> None:
        self.routes: list[tuple[str, re.Pattern, Handler]] = []

    def add(self, method: str, pattern: str, fn: Handler) -> None:
        rx = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern) + "$")
        self.routes.append((method, rx, fn))

    def match(self, method: str, path: str) -> tuple[Handler, dict] | None:
        found_path = False
        for m, rx, fn in self.routes:
            mm = rx.match(path)
            if mm:
                found_path = True
                if m == method:
                    return fn, mm.groupdict()
        if found_path:
            raise HTTPError(405, "method_not_allowed")
        return None


class Raw:
    """Non-JSON response."""

    def __init__(self, body: bytes, content_type: str, status: int = 200, headers: dict | None = None):
        self.body, self.content_type, self.status, self.headers = body, content_type, status, headers or {}


def make_server(host: str, port: int, router: Router, *, on_error: Callable[[Exception], tuple[int, dict]] | None = None,
                tls: dict | None = None, access_log: Callable[[str], None] | None = None) -> ThreadingHTTPServer:
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "uao"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:  # quiet by default
            if access_log:
                access_log(fmt % args)

        def _send(self, status: int, payload: Any, extra: dict | None = None) -> None:
            if isinstance(payload, Raw):
                body, ctype, status = payload.body, payload.content_type, payload.status
                extra = {**(extra or {}), **payload.headers}
            else:
                body = json.dumps(payload).encode()  # strict: never stringify non-JSON values to clients
                ctype = "application/json"
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _handle(self, method: str) -> None:
            try:
                u = urlsplit(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                is_raw = ctype == RAW_TYPE
                is_raw_upload = method == "POST" and RAW_UPLOAD_RE.fullmatch(u.path) is not None
                if length < 0 or length > (MAX_RAW_BODY if (is_raw or is_raw_upload) else MAX_BODY):
                    raise HTTPError(413, "payload_too_large")
                raw = self.rfile.read(length) if length else b""
                body = None
                if raw and not is_raw and not is_raw_upload:
                    try:
                        # parse_constant rejects NaN/Infinity/-Infinity: not JSON, and storing
                        # them would break strict-JSON persistence (db.dumps allow_nan=False).
                        body = json.loads(raw, parse_constant=_reject_constant)
                    except ValueError:
                        raise HTTPError(400, "invalid_json")
                m = router.match(method, u.path)
                if m is None:
                    raise HTTPError(404, "not_found")
                fn, params = m
                peer = None
                try:
                    peer = self.connection.getpeercert() if isinstance(self.connection, ssl.SSLSocket) else None
                except Exception:
                    peer = None
                req = Request(method, u.path, parse_qs(u.query), {k.lower(): v for k, v in self.headers.items()},
                              body, params, peer)
                req.content_type = ctype
                if is_raw:
                    req.raw = raw
                out = fn(req)
                status = 200
                if isinstance(out, tuple):
                    status, out = out
                self._send(status, out)
            except HTTPError as e:
                self._send(e.status, {"error": e.code, "message": e.message})
            except Exception as e:  # mapped by the application
                if on_error:
                    status, payload = on_error(e)
                else:
                    status, payload = 500, {"error": "internal"}
                try:
                    self._send(status, payload)
                except Exception:
                    pass  # client already disconnected; nothing left to report

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

        def do_PUT(self) -> None:
            self._handle("PUT")

        def do_DELETE(self) -> None:
            self._handle("DELETE")

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        request_queue_size = 256

    srv = Server((host, port), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(tls["cert"], tls["key"])
        if tls.get("client_ca"):
            ctx.load_verify_locations(tls["client_ca"])
            ctx.verify_mode = ssl.CERT_REQUIRED if tls.get("require_client_cert", True) else ssl.CERT_OPTIONAL
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def serve_in_thread(srv: ThreadingHTTPServer) -> threading.Thread:
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
    t.start()
    return t


class Client:
    """JSON client with failover across control-plane replicas and bounded retries for transport errors."""

    def __init__(self, base_urls: list[str] | str, token: str | None = None, *, ca: str | None = None,
                 cert: str | None = None, key: str | None = None, timeout: float = 10.0, retries: int = 2):
        self.urls = [base_urls] if isinstance(base_urls, str) else list(base_urls)
        self.token = token
        self.timeout = timeout
        self.retries = retries
        self._i = random.randrange(len(self.urls))
        self.ctx = None
        if any(u.startswith("https") for u in self.urls):
            self.ctx = ssl.create_default_context(cafile=ca)
            if cert:
                self.ctx.load_cert_chain(cert, key)

    def request(self, method: str, path: str, body: Any = None, *, headers: dict | None = None,
                timeout: float | None = None, raw: bytes | None = None) -> Any:
        if raw is not None:
            data, ctype = raw, RAW_TYPE
        else:
            data, ctype = (None if body is None else json.dumps(body).encode()), "application/json"
        hdrs = {"Content-Type": ctype, **(headers or {})}
        if self.token:
            hdrs["Authorization"] = f"Bearer {self.token}"
        last: Exception | None = None
        for attempt in range(self.retries + 1):
            for _ in range(len(self.urls)):
                url = self.urls[self._i % len(self.urls)] + path
                req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=timeout or self.timeout, context=self.ctx) as r:
                        raw = r.read()
                        return json.loads(raw) if raw and r.headers.get("Content-Type", "").startswith(
                            "application/json") else raw
                except urllib.error.HTTPError as e:
                    raw = e.read()
                    try:
                        payload = json.loads(raw)
                    except ValueError:
                        payload = {"error": "http_error", "message": raw[:200].decode(errors="replace")}
                    if e.code in (502, 503, 504):
                        last = HTTPError(e.code, payload.get("error", "unavailable"), payload.get("message", ""))
                        self._i += 1
                        continue
                    raise HTTPError(e.code, payload.get("error", "error"), payload.get("message", ""))
                except (urllib.error.URLError, ConnectionError, socket.timeout, TimeoutError, OSError) as e:
                    last = e
                    self._i += 1
            if attempt < self.retries:
                time.sleep(min(2.0, 0.1 * (2 ** attempt)))
        if isinstance(last, HTTPError):
            raise last
        raise ConnectionError(f"control plane unreachable: {type(last).__name__}: {last}")

    def get(self, path: str, **kw: Any) -> Any:
        return self.request("GET", path, **kw)

    def post(self, path: str, body: Any = None, **kw: Any) -> Any:
        return self.request("POST", path, body if body is not None else {}, **kw)

    def put(self, path: str, body: Any = None, **kw: Any) -> Any:
        return self.request("PUT", path, body if body is not None else {}, **kw)
