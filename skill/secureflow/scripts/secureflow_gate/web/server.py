"""Local web console.

Binds to the loopback interface only. API calls need a random token that is printed at
start and never served. Host and Origin checks stop DNS rebinding and cross-site requests.
The browser cannot choose paths: it can only run targets declared in the workspace file.
"""

from __future__ import annotations

import json
import re
import secrets
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from .. import __version__
from ..assessment.compare import compare_records
from ..assessment.ledger import LedgerError, Store
from ..assessment.render import FORMATS, export_record
from ..assessment.runner import run_assessment
from ..assessment.workspace import KINDS, load_workspace
from ..catalog import list_checks

_STATIC = Path(__file__).resolve().parent / "static"
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
}
_MAX_BODY = 64 * 1024
_RECORD = re.compile(r"^/api/assessments/([A-Za-z0-9-]+)(/export)?$")
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
}


class _HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows, address reuse would let a second process share the port.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, workspace: Path, port: int, read_only: bool) -> None:
        super().__init__(("127.0.0.1", port), _Handler)
        self.workspace_path = Path(workspace)
        self.read_only = read_only
        self.token = secrets.token_urlsafe(32)
        self.assessment_lock = threading.Lock()

    @property
    def url(self) -> str:
        return "http://127.0.0.1:%d/#token=%s" % (self.server_address[1], self.token)


class _Handler(BaseHTTPRequestHandler):
    server: ConsoleServer
    server_version = "SecureFlow"
    sys_version = ""
    timeout = 15

    # --- plumbing --------------------------------------------------------------------------

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - inherited name
        """Requests are not logged; failures are reported by :meth:`_handle`."""

    def _send(self, status: int, body: bytes, content_type: str, extra: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in {**_HEADERS, **(extra or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, data: Any) -> None:
        self._send(status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError as exc:
            raise _HttpError(400, "Invalid Content-Length.") from exc
        if length < 0 or length > _MAX_BODY:
            raise _HttpError(413, "The request body is too large.")
        return self.rfile.read(length)

    def _check_source(self) -> None:
        port = self.server.server_address[1]
        hosts = {"127.0.0.1:%d" % port, "localhost:%d" % port}
        if (self.headers.get("Host") or "").lower() not in hosts:
            raise _HttpError(403, "Unexpected Host header.")
        origin = self.headers.get("Origin")
        if origin is not None and origin.lower() not in {"http://" + host for host in hosts}:
            raise _HttpError(403, "Cross-origin requests are not allowed.")

    def _check_token(self) -> None:
        sent = (self.headers.get("X-SecureFlow-Token") or "").encode("utf-8", "surrogateescape")
        if not secrets.compare_digest(sent, self.server.token.encode("ascii")):
            raise _HttpError(401, "Open the address printed by 'secureflow serve' to sign in.")

    def _handle(self, method: str) -> None:
        try:
            body = self._body()
            self._check_source()
            url = urlsplit(self.path)
            if method == "GET" and url.path in _ASSETS:
                name, content_type = _ASSETS[url.path]
                self._send(200, (_STATIC / name).read_bytes(), content_type)
                return
            if not url.path.startswith("/api/"):
                raise _HttpError(404, "Not found.")
            self._check_token()
            query = {key: values[-1] for key, values in parse_qs(url.query).items()}
            self._route(method, url.path, query, body)
        except _HttpError as exc:
            self._json(exc.status, {"error": str(exc)})
        except (ValueError, OSError, RuntimeError) as exc:
            if isinstance(exc, ConnectionError):
                return
            self._json(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - the server must answer, and report, unexpected failures
            print("secureflow: unexpected error in %s %s: %r" % (method, self.path, exc), file=sys.stderr)
            self._json(500, {"error": "Unexpected error. Details are in the terminal that runs 'secureflow serve'."})

    def do_GET(self) -> None:  # noqa: N802 - inherited name
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802 - inherited name
        self._handle("POST")

    # --- API -------------------------------------------------------------------------------

    def _route(self, method: str, path: str, query: Dict[str, str], body: bytes) -> None:
        store = Store(load_workspace(self.server.workspace_path))
        if method == "GET" and path == "/api/state":
            self._json(200, self._state(store))
        elif method == "GET" and path == "/api/checks":
            self._json(200, {"checks": list_checks()})
        elif method == "GET" and path == "/api/compare":
            if not query.get("base") or not query.get("head"):
                raise _HttpError(400, "Choose two assessments to compare.")
            self._json(200, compare_records(store.load(query["base"]), store.load(query["head"])))
        elif method == "POST" and path == "/api/assessments":
            self._assess(store, body)
        elif method == "GET" and _RECORD.match(path):
            match = _RECORD.match(path)
            assert match is not None
            self._record(store, match.group(1), bool(match.group(2)), query)
        else:
            raise _HttpError(404, "Not found.")

    def _view(self, store: Store, record_id: str) -> Dict[str, Any]:
        return {"record": store.load(record_id), "verification": store.verify(record_id)}

    def _state(self, store: Store) -> Dict[str, Any]:
        workspace = store.workspace
        history = list(reversed(store.history()))
        return {
            "version": __version__,
            "read_only": self.server.read_only,
            "workspace": {
                "name": workspace.name, "owner": workspace.owner, "scope": workspace.scope,
                "evidence_ttl_days": workspace.evidence_ttl_days, "profiles": sorted(workspace.profiles),
                "targets": [
                    {"id": t.id, "kind": t.kind, "kind_label": KINDS[t.kind], "path": t.declared_path,
                     "description": t.description, "present": t.path.exists()}
                    for t in workspace.targets
                ],
            },
            "history": history,
            "ledger_problems": store.verify_chain(),
            "latest": self._view(store, history[0]["id"]) if history else None,
        }

    def _assess(self, store: Store, body: bytes) -> None:
        if self.server.read_only:
            raise _HttpError(403, "This console is read-only.")
        try:
            options = json.loads(body.decode("utf-8") or "{}")
        except ValueError as exc:
            raise _HttpError(400, "The request is not valid JSON.") from exc
        if not isinstance(options, dict) or set(options) - {"profile"}:
            raise _HttpError(400, "Only 'profile' can be set.")
        profile = options.get("profile")
        if profile is not None and not isinstance(profile, str):
            raise _HttpError(400, "profile must be text.")
        if not self.server.assessment_lock.acquire(blocking=False):
            raise _HttpError(409, "An assessment is already running.")
        try:
            record = run_assessment(store.workspace, profile or None)
            store.save(record)
        finally:
            self.server.assessment_lock.release()
        self._json(201, {"id": record["id"]})

    def _record(self, store: Store, record_id: str, export: bool, query: Dict[str, str]) -> None:
        try:
            record = store.load(record_id)
        except LedgerError as exc:
            raise _HttpError(404, str(exc)) from exc
        if not export:
            self._json(200, self._view(store, record_id))
            return
        fmt = query.get("format", "html")
        if fmt not in FORMATS:
            raise _HttpError(400, "Unknown format.")
        content_type, suffix = FORMATS[fmt]
        disposition = {"Content-Disposition": 'attachment; filename="%s.%s"' % (record_id, suffix)}
        self._send(200, export_record(record, fmt).encode("utf-8"), content_type, disposition)


def create_server(workspace: Path, port: int, read_only: bool = False) -> ConsoleServer:
    return ConsoleServer(workspace, port, read_only)


def serve(workspace: Path, port: int, read_only: bool = False, open_browser: bool = False) -> int:
    load_workspace(workspace)
    server = create_server(workspace, port, read_only)
    print("SecureFlow console: %s" % server.url)
    print("The address contains an access token for this session. Press Ctrl+C to stop.", flush=True)
    if open_browser:
        webbrowser.open(server.url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


__all__: Tuple[str, ...] = ("create_server", "serve")
