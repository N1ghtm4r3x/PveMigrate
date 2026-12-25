"""Local HTTP server for the PveMigrate web interface and JSON API."""

from __future__ import annotations

import json
import sys
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import __version__
from .errors import PveMigrateError
from .migration import JobManager, preflight, probe_side

WEB_ROOT = (Path(__file__).resolve().parent / "web").resolve()
MAX_BODY_BYTES = 1_000_000

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
}

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".woff2": "font/woff2",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}


def _loopback_name(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


class PveMigrateServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], manager: JobManager, *, loopback_only: bool) -> None:
        self.job_manager = manager
        self.loopback_only = loopback_only
        super().__init__(address, RequestHandler)


class RequestHandler(BaseHTTPRequestHandler):
    server_version = "PveMigrate"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # Keep the terminal quiet and never write request bodies or credentials to logs.
    def log_message(self, fmt: str, *args) -> None:  # noqa: A003
        return

    # -- helpers ------------------------------------------------------------

    def _send_bytes(self, status: int, body: bytes, content_type: str, *, cache: str = "no-store") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _send_json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_error_json(
        self,
        status: int,
        code: str,
        title: str,
        message: str,
        hint: str | None = None,
    ) -> None:
        error: dict = {"code": code, "title": title, "message": message}
        if hint:
            error["hint"] = hint
        self._send_json(status, {"error": error})

    def _host_header(self) -> str:
        return (self.headers.get("Host") or "").strip()

    def _check_host(self) -> bool:
        if not getattr(self.server, "loopback_only", True):
            return True
        host = self._host_header()
        try:
            hostname = urllib.parse.urlsplit("//" + host).hostname or ""
        except ValueError:
            hostname = ""
        return hostname in ("localhost", "127.0.0.1", "::1") or hostname.endswith(".localhost")

    def _check_origin(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return True
        try:
            origin_netloc = urllib.parse.urlsplit(origin).netloc.lower()
        except ValueError:
            return False
        allowed = set()
        for value in (self.headers.get("Host"), self.headers.get("X-Forwarded-Host")):
            if value:
                allowed.add(value.split(",")[0].strip().lower())
        if origin_netloc and origin_netloc in allowed:
            return True
        # A local reverse proxy can rewrite Host while the browser still sees a
        # same-origin request. Browsers set this header themselves and pages
        # cannot forge it, so it is safe to use as an extra same-origin signal.
        sec_fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        return sec_fetch_site in ("same-origin", "none")

    def _read_json(self) -> dict:
        content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise PveMigrateError(
                "Requests to the local API must use JSON.",
                code="unsupported_media_type",
                title="Invalid request",
                status=415,
            )
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length is not None else -1
        except ValueError:
            length = -1
        if length < 0:
            raise PveMigrateError(
                "The request size is missing or not valid.",
                code="invalid_request",
                title="Invalid request",
                status=400,
            )
        if length > MAX_BODY_BYTES:
            raise PveMigrateError(
                "The request is too large.",
                code="request_too_large",
                title="Request too large",
                status=413,
            )
        raw = self.rfile.read(length) if length else b""
        if not raw:
            raise PveMigrateError(
                "The request body is empty.",
                code="invalid_request",
                title="Invalid request",
                status=400,
            )
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise PveMigrateError(
                "The request body is not valid JSON.",
                code="invalid_request",
                title="Invalid request",
                status=400,
            ) from exc
        if not isinstance(payload, dict):
            raise PveMigrateError(
                "The request body must be a JSON object.",
                code="invalid_request",
                title="Invalid request",
                status=400,
            )
        return payload

    # -- routing ------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._send_error_json(405, "method_not_allowed", "Method not allowed", "This method is not supported.")

    def do_DELETE(self) -> None:  # noqa: N802
        self._send_error_json(405, "method_not_allowed", "Method not allowed", "This method is not supported.")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_error_json(405, "method_not_allowed", "Method not allowed", "This method is not supported.")

    def _handle(self, method: str) -> None:
        if not self._check_host():
            self._send_error_json(
                403,
                "invalid_host",
                "Request blocked",
                "PveMigrate only accepts requests addressed to localhost.",
                "Open the local URL printed by PveMigrate.",
            )
            return

        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        try:
            if path.startswith("/api/"):
                self._handle_api(method, path)
            elif method == "GET":
                self._serve_static(path)
            else:
                self._send_error_json(404, "not_found", "Not found", "The requested page does not exist.")
        except PveMigrateError as exc:
            status = exc.status if isinstance(exc.status, int) and 400 <= exc.status <= 599 else 400
            self._send_json(status, {"error": exc.to_dict()})
        except Exception:
            traceback.print_exc(file=sys.stderr)
            self._send_error_json(
                500,
                "internal_error",
                "Unexpected error",
                "The local PveMigrate server hit an unexpected error.",
                "Check the terminal where PveMigrate is running for details.",
            )

    def _handle_api(self, method: str, path: str) -> None:
        if path == "/api/health":
            if method != "GET":
                self._send_error_json(405, "method_not_allowed", "Method not allowed", "Use GET for this endpoint.")
                return
            self._send_json(200, {"ok": True, "version": __version__})
            return

        if method != "POST":
            if path.startswith("/api/jobs/") and method == "GET":
                pass
            else:
                self._send_error_json(405, "method_not_allowed", "Method not allowed", "Use POST for this endpoint.")
                return

        if not self._check_origin():
            self._send_error_json(
                403,
                "invalid_origin",
                "Request blocked",
                "The request came from a different web page.",
            )
            return

        manager: JobManager = self.server.job_manager  # type: ignore[attr-defined]

        if path == "/api/probe" and method == "POST":
            body = self._read_json()
            result = probe_side(body.get("side"))
            self._send_json(200, result)
            return

        if path == "/api/preflight" and method == "POST":
            body = self._read_json()
            result = preflight(body)
            self._send_json(200, result)
            return

        if path == "/api/jobs" and method == "POST":
            body = self._read_json()
            result = manager.create(body)
            self._send_json(202, result)
            return

        if path.startswith("/api/jobs/") and method == "GET":
            job_id = path[len("/api/jobs/"):].strip("/")
            if "/" in job_id or not job_id:
                self._send_error_json(404, "not_found", "Not found", "The requested move does not exist.")
                return
            result = manager.get(job_id)
            self._send_json(200, result)
            return

        self._send_error_json(404, "not_found", "Not found", "The requested API endpoint does not exist.")

    def _serve_static(self, path: str) -> None:
        if path in ("/", "/index.html"):
            relative = "index.html"
        elif path.startswith("/static/"):
            relative = urllib.parse.unquote(path[len("/static/"):])
        else:
            self._send_error_json(404, "not_found", "Not found", "The requested page does not exist.")
            return
        if (
            not relative
            or relative.startswith("/")
            or "\\" in relative
            or "\x00" in relative
            or any(part in ("", ".", "..") for part in relative.split("/"))
        ):
            self._send_error_json(404, "not_found", "Not found", "The requested file does not exist.")
            return
        candidate = (WEB_ROOT / relative).resolve()
        try:
            candidate.relative_to(WEB_ROOT)
        except ValueError:
            self._send_error_json(404, "not_found", "Not found", "The requested file does not exist.")
            return
        if not candidate.is_file():
            self._send_error_json(404, "not_found", "Not found", "The requested file does not exist.")
            return
        try:
            body = candidate.read_bytes()
        except OSError:
            self._send_error_json(500, "read_error", "Could not read file", "The local PveMigrate server could not read this file.")
            return
        content_type = MIME_TYPES.get(candidate.suffix.lower(), "application/octet-stream")
        self._send_bytes(200, body, content_type, cache="no-cache")


def create_server(host: str = "127.0.0.1", port: int = 8765) -> PveMigrateServer:
    manager = JobManager()
    server = PveMigrateServer((host, port), manager, loopback_only=_loopback_name(host))
    return server
