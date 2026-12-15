"""Local web UI: upload an .eml, read the report, download it. No JavaScript.

Only for use on this computer. The server listens on 127.0.0.1 and refuses requests
whose Host header is not a loopback name (blocks DNS rebinding). Pages carry a strict
Content-Security-Policy (no script at all), uploads need a CSRF token tied to a
SameSite=Strict session cookie, and each report can be opened only from the browser
session that created it. Analyses run in the sandbox worker (time and memory caps),
at most a few at a time. Reports are kept in memory and lost when the server stops;
evidence copies are kept on disk like the CLI does, unless turned off.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import zlib
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, redirect, render_template, request, url_for
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from albireo import __version__
from albireo.analysis import AnalysisOptions
from albireo.core.intake import take_in_bytes
from albireo.errors import AlbireoError, AnalysisFailed, AnalysisTimeout
from albireo.iocs import defang_iocs, to_csv, to_json
from albireo.limits import MIB
from albireo.present import build_view
from albireo.render_html import render_html
from albireo.render_pdf import render_pdf
from albireo.sandbox import SandboxLimits, run_analysis
from albireo.text import defang_report, safe_display

SESSION_COOKIE = "albireo_session"
DEFAULT_STORE_BYTES = 256 * MIB  # compressed reports kept in memory
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]")
_REPORT_ID = re.compile(r"^[A-Za-z0-9_-]{20,64}$")

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # Not "no-referrer": with it, browsers send "Origin: null" on form posts, which the
    # cross-site check below must refuse. same-origin never sends anything to other sites.
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}

DOWNLOADS = {
    "report.pdf": "application/pdf",
    "report.html": "text/html; charset=utf-8",
    "report.json": "application/json",
    "iocs.csv": "text/csv; charset=utf-8",
    "iocs.json": "application/json",
}


@dataclass(frozen=True, slots=True)
class WebSettings:
    options: AnalysisOptions
    evidence_dir: Path | None  # None: --no-store
    sandbox: SandboxLimits = field(default_factory=SandboxLimits)
    port: int = 8765
    max_reports: int = 50
    max_store_bytes: int = DEFAULT_STORE_BYTES
    max_concurrent: int = 2


@dataclass(slots=True)
class _Stored:
    owner: str
    blob: bytes  # the report as zlib-compressed JSON: small, and its size is exact
    name: str
    verdict: str
    created: datetime


class ReportStore:
    """The most recent reports, in memory, each readable only by its own session.

    Reports are kept compressed, within a count limit and a byte budget; the oldest go
    first. The newest report is always kept, even if it alone exceeds the budget.
    """

    def __init__(self, capacity: int, max_bytes: int = DEFAULT_STORE_BYTES) -> None:
        self._capacity = capacity
        self._max_bytes = max_bytes
        self._items: OrderedDict[str, _Stored] = OrderedDict()
        self._bytes = 0
        self._lock = threading.Lock()

    @property
    def size(self) -> tuple[int, int]:
        """(number of reports, compressed bytes held)"""
        with self._lock:
            return len(self._items), self._bytes

    def add(self, owner: str, report: dict[str, Any]) -> str:
        report_id = secrets.token_urlsafe(24)
        blob = zlib.compress(json.dumps(report, ensure_ascii=True).encode("ascii"), 6)
        item = _Stored(
            owner,
            blob,
            safe_display(report["evidence"]["source_name"], 80),
            report["verdict"]["verdict"],
            datetime.now(UTC),
        )
        with self._lock:
            self._items[report_id] = item
            self._bytes += len(blob)
            while len(self._items) > 1 and (
                len(self._items) > self._capacity or self._bytes > self._max_bytes
            ):
                _, old = self._items.popitem(last=False)
                self._bytes -= len(old.blob)
        return report_id

    def get(self, owner: str, report_id: str) -> dict[str, Any] | None:
        with self._lock:
            item = self._items.get(report_id)
        if item is None or not hmac.compare_digest(item.owner, owner):
            return None
        return json.loads(zlib.decompress(item.blob))

    def recent(self, owner: str, limit: int = 10) -> list[tuple[str, _Stored]]:
        with self._lock:
            items = [(k, v) for k, v in self._items.items() if hmac.compare_digest(v.owner, owner)]
        return list(reversed(items))[:limit]


def _source_name(filename: str | None) -> str:
    name = (filename or "upload.eml").replace("\\", "/").rsplit("/", 1)[-1].strip()
    return name[:200] or "upload.eml"


def create_app(settings: WebSettings) -> Flask:
    app = Flask(__name__.split(".")[0], template_folder="templates", static_folder="static")
    max_bytes = settings.options.limits.max_file_bytes
    app.config.update(
        MAX_CONTENT_LENGTH=max_bytes + 64 * 1024,  # the file plus the form around it
        MAX_FORM_MEMORY_SIZE=64 * 1024,
        MAX_FORM_PARTS=10,
        SESSION_COOKIE_NAME="albireo_unused",  # Flask's own session is not used
        SEND_FILE_MAX_AGE_DEFAULT=0,
    )
    secret = secrets.token_bytes(32)  # per server run: tokens die with the server
    store = ReportStore(settings.max_reports, settings.max_store_bytes)
    slots = threading.BoundedSemaphore(settings.max_concurrent)
    allowed_hosts = {h for name in LOOPBACK_HOSTS for h in (name, f"{name}:{settings.port}")}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    def session_id() -> str | None:
        value = request.cookies.get(SESSION_COOKIE, "")
        return value if _REPORT_ID.match(value) else None

    def csrf_token(session: str) -> str:
        return hmac.new(secret, session.encode(), hashlib.sha256).hexdigest()

    def error(status: int, title: str, message: str) -> Response:
        page = render_template("error.html", title=title, message=message, version=__version__)
        return Response(page, status=status, mimetype="text/html")

    @app.before_request
    def check_host() -> Response | None:
        if request.host.lower() not in allowed_hosts:
            return error(400, "Wrong host", "Open Albireo at http://127.0.0.1 on this computer.")
        return None

    @app.after_request
    def harden(response: Response) -> Response:
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)  # a view may set a stricter one
        return response

    @app.errorhandler(HTTPException)
    def http_error(exc: HTTPException) -> Response:
        if isinstance(exc, RequestEntityTooLarge):
            return error(413, "File too large", f"The limit is {max_bytes // MIB} MB.")
        message = exc.description if exc.description != type(exc).description else ""
        return error(exc.code or 500, exc.name, message or "")

    @app.get("/")
    def index() -> Response:
        session = session_id() or secrets.token_urlsafe(32)
        recent = [
            {
                "id": rid,
                "name": item.name,
                "verdict": item.verdict,
                "when": item.created.strftime("%H:%M:%S UTC"),
            }
            for rid, item in store.recent(session)
        ]
        page = render_template(
            "index.html",
            csrf_token=csrf_token(session),
            store_default=settings.evidence_dir is not None,
            max_mb=max_bytes // MIB,
            timeout=settings.sandbox.timeout_seconds,
            memory_mb=settings.sandbox.memory_mb,
            reports=recent,
            version=__version__,
        )
        response = Response(page, mimetype="text/html")
        response.set_cookie(SESSION_COOKIE, session, httponly=True, samesite="Strict", path="/")
        return response

    @app.post("/analyze")
    def analyze() -> Response:
        session = session_id()
        token = request.form.get("csrf_token", "")
        if session is None or not hmac.compare_digest(token, csrf_token(session)):
            return error(
                400, "Form expired", "Reload the upload page and try again (cookies required)."
            )
        origin = request.headers.get("Origin")
        same_site = request.headers.get("Sec-Fetch-Site", "same-origin") in {"same-origin", "none"}
        if not same_site or (origin and origin.lower() not in allowed_origins):
            return error(400, "Refused", "Uploads are accepted only from Albireo's own page.")
        upload = request.files.get("eml")
        if upload is None:
            return error(400, "No file", "Choose an .eml file to analyse.")
        data = upload.stream.read(max_bytes + 1)
        if not data:
            return error(400, "Empty file", "The uploaded file is empty.")
        if len(data) > max_bytes:
            return error(413, "File too large", f"The limit is {max_bytes // MIB} MB.")
        if not slots.acquire(blocking=False):
            return error(503, "Busy", "Other analyses are running. Try again in a moment.")
        try:
            keep = settings.evidence_dir is not None and not request.form.get("no_store")
            evidence = take_in_bytes(
                data,
                source_name=_source_name(upload.filename),
                evidence_dir=settings.evidence_dir if keep else None,
            )
            report = run_analysis(data, evidence, settings.options, settings.sandbox)
        except (AnalysisTimeout, AnalysisFailed) as exc:
            return error(422, "Analysis stopped", str(exc))
        except AlbireoError as exc:
            return error(400, "Cannot analyse this file", str(exc))
        finally:
            slots.release()
        report_id = store.add(session, report)
        return redirect(url_for("report", report_id=report_id), code=303)

    def owned_report(report_id: str) -> dict[str, Any]:
        session = session_id()
        report = store.get(session, report_id) if session and _REPORT_ID.match(report_id) else None
        if report is None:
            abort(
                404,
                description="This report does not exist. Reports are kept only in memory, "
                "for the browser session that created them, and are gone when the server stops.",
            )
        return report

    @app.get("/r/<report_id>")
    def report(report_id: str) -> Response:
        data = owned_report(report_id)
        page = render_template(
            "report.html", view=build_view(data), report_id=report_id, version=__version__
        )
        return Response(page, mimetype="text/html")

    @app.get("/r/<report_id>/<kind>")
    def download(report_id: str, kind: str) -> Response:
        data = owned_report(report_id)
        if kind not in DOWNLOADS:
            abort(404)
        raw = request.args.get("raw") == "1" and kind in {"report.json", "iocs.csv", "iocs.json"}
        body: str | bytes
        if kind == "report.pdf":
            body = render_pdf(data)
        elif kind == "report.html":
            body = render_html(data)
        elif kind == "report.json":
            out = {**data, "defanged": False} if raw else {**defang_report(data), "defanged": True}
            body = json.dumps(out, indent=2, ensure_ascii=True)
        else:
            iocs = data["iocs"] if raw else defang_iocs(data["iocs"])
            body = to_csv(iocs) if kind == "iocs.csv" else to_json(iocs, data, defanged=not raw)
        stem = f"albireo-{data['evidence']['sha256'][:12]}{'-raw' if raw else ''}"
        response = Response(body, mimetype=DOWNLOADS[kind])
        response.headers["Content-Disposition"] = f'attachment; filename="{stem}-{kind}"'
        if kind == "report.html":  # opened from disk later, it carries its own CSP too
            response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
        return response

    return app


def serve(settings: WebSettings) -> None:  # pragma: no cover - runs until stopped
    import logging

    from werkzeug.serving import WSGIRequestHandler, make_server

    class Handler(WSGIRequestHandler):
        server_version = "Albireo"  # no software versions in responses
        sys_version = ""

    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    server = make_server(
        "127.0.0.1", settings.port, create_app(settings), threaded=True, request_handler=Handler
    )
    print(f"Albireo web UI: http://127.0.0.1:{settings.port}/  (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
