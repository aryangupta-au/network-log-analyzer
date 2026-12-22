"""REST API for the Network Log Analyser.

Structured like a FastAPI application -- declarative routes, dataclass
request/response models, dependency-style injection of config and
storage -- but implemented on the standard-library WSGI interface
(``wsgiref``) so it runs anywhere Python does, with zero installs.
FastAPI is not required; see "Swapping in FastAPI" in the README for
the mechanical translation (the models and handler logic carry over
unchanged, only the transport glue differs).

Endpoints
---------
``GET  /health``          liveness probe (version, storage counts)
``GET  /``                service index: endpoints and rule list
``GET  /openapi.json``    machine-readable endpoint description
``POST /analyze``         analyse uploaded log text, store, return findings
``GET  /findings``        stored findings; filter by severity/rule/ip/user
``GET  /findings/{id}``   one stored finding
``GET  /stats``           aggregate counts over everything stored

``POST /analyze`` accepts either JSON::

    {"log_text": "...", "format": "auto", "year": 2026, "source": "upload"}

or a raw ``text/plain`` body (format/year then come from the query
string).  Bodies are capped by ``api.max_upload_bytes`` (default
5 MiB); oversized uploads get ``413`` and are never parsed.

Security posture: there is **no authentication** -- this is a
single-operator analyst tool.  Bind to localhost (the default) or put
it behind a reverse proxy that provides auth and TLS.  Responses set
``X-Content-Type-Options: nosniff`` and ``Cache-Control: no-store``
because findings contain sensitive log evidence.

Run it::

    python -m analyzer.api                 # 127.0.0.1:8000, in-memory DB
    ANALYZER_DB=analyser.db python -m analyzer.api --port 8000
    python -m analyzer serve --db analyser.db --config config.toml
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import parse_qs
from wsgiref.simple_server import make_server

from . import __version__
from .config import AppConfig, resolve_config
from .detectors import ALL_RULE_IDS, run_all_detectors
from .models import SEVERITIES
from .parsers import parse_lines
from .report import summarise
from .storage import Storage

FORMATS = ("auto", "auth", "apache", "windows")


class ApiError(Exception):
    """An error that maps directly onto an HTTP response."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


# --------------------------------------------------------------------------
# Request / response models (the FastAPI-style layer)
# --------------------------------------------------------------------------

@dataclass
class AnalyzeRequest:
    """Body of ``POST /analyze``."""

    log_text: str
    format: str = "auto"
    year: Optional[int] = None
    source: str = "api-upload"

    @classmethod
    def from_dict(cls, data: Any) -> "AnalyzeRequest":
        if not isinstance(data, dict):
            raise ApiError(422, "request body must be a JSON object")
        unknown = set(data) - {"log_text", "format", "year", "source"}
        if unknown:
            raise ApiError(422, f"unknown field(s): {', '.join(sorted(unknown))}")
        log_text = data.get("log_text")
        if not isinstance(log_text, str) or not log_text.strip():
            raise ApiError(422, "log_text is required and must be non-empty text")
        fmt = data.get("format", "auto")
        if fmt not in FORMATS:
            raise ApiError(422, f"format must be one of {', '.join(FORMATS)}")
        year = data.get("year")
        if year is not None and (not isinstance(year, int)
                                 or isinstance(year, bool)
                                 or not 1970 <= year <= 2100):
            raise ApiError(422, "year must be an integer between 1970 and 2100")
        source = data.get("source", "api-upload")
        if not isinstance(source, str) or len(source) > 200:
            raise ApiError(422, "source must be a string of at most 200 characters")
        return cls(log_text=log_text, format=fmt, year=year, source=source)


@dataclass
class HealthResponse:
    status: str
    version: str
    total_runs: int
    total_events: int
    total_findings: int


@dataclass
class AnalyzeResponse:
    run_id: int
    source: str
    summary: dict[str, Any]
    findings: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class FindingsResponse:
    total: int
    limit: int
    offset: int
    findings: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ErrorResponse:
    detail: str


# --------------------------------------------------------------------------
# Dependencies (injected, FastAPI ``Depends`` style)
# --------------------------------------------------------------------------

@dataclass
class Dependencies:
    config: AppConfig
    storage: Storage


def get_dependencies(config: Optional[AppConfig] = None,
                     storage: Optional[Storage] = None) -> Dependencies:
    """Build the dependency bundle; storage defaults to in-memory."""
    config = config or AppConfig()
    if storage is None:
        storage = Storage(config.database_path or ":memory:")
    return Dependencies(config=config, storage=storage)


# --------------------------------------------------------------------------
# The WSGI application
# --------------------------------------------------------------------------

_STATUS_TEXT = {
    200: "200 OK", 201: "201 Created", 400: "400 Bad Request",
    404: "404 Not Found", 405: "405 Method Not Allowed",
    413: "413 Payload Too Large", 415: "415 Unsupported Media Type",
    422: "422 Unprocessable Entity", 500: "500 Internal Server Error",
}


class AnalyzerAPI:
    """WSGI callable exposing the analyser over HTTP/JSON."""

    def __init__(self, dependencies: Optional[Dependencies] = None):
        self.deps = dependencies or get_dependencies()
        # (method, path pattern, handler) -- the route table.
        self.routes: list[tuple[str, re.Pattern, Callable]] = [
            ("GET", re.compile(r"^/$"), self.index),
            ("GET", re.compile(r"^/health$"), self.health),
            ("GET", re.compile(r"^/openapi\.json$"), self.openapi),
            ("POST", re.compile(r"^/analyze$"), self.analyze),
            ("GET", re.compile(r"^/findings$"), self.list_findings),
            ("GET", re.compile(r"^/findings/(?P<finding_id>\d+)$"),
             self.get_finding),
            ("GET", re.compile(r"^/stats$"), self.stats),
        ]

    # -- transport --------------------------------------------------------
    def __call__(self, environ, start_response):
        method = environ.get("REQUEST_METHOD", "GET").upper()
        path = environ.get("PATH_INFO", "/") or "/"
        query = {key: values[0] for key, values in
                 parse_qs(environ.get("QUERY_STRING", "")).items()}
        try:
            handler, params, allowed = self._match(method, path)
            if handler is None:
                if allowed:
                    raise ApiError(
                        405, f"{method} not allowed on {path}; "
                             f"use {', '.join(sorted(allowed))}")
                raise ApiError(404, f"no such endpoint: {method} {path}")
            status, payload = handler(environ, query, **params)
        except ApiError as exc:
            status, payload = exc.status, asdict(ErrorResponse(exc.detail))
        except Exception:  # never leak a stack trace to the client
            status, payload = 500, asdict(ErrorResponse("internal server error"))
        body = json.dumps(payload).encode("utf-8")
        start_response(_STATUS_TEXT[status], [
            ("Content-Type", "application/json"),
            ("Content-Length", str(len(body))),
            ("X-Content-Type-Options", "nosniff"),
            ("Cache-Control", "no-store"),
        ])
        return [body]

    def _match(self, method: str, path: str):
        allowed = set()
        for route_method, pattern, handler in self.routes:
            match = pattern.match(path)
            if match:
                if route_method == method:
                    return handler, match.groupdict(), allowed
                allowed.add(route_method)
        return None, {}, allowed

    def _read_body(self, environ) -> bytes:
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise ApiError(400, "invalid Content-Length") from None
        limit = self.deps.config.max_upload_bytes
        if length > limit:
            raise ApiError(413, f"upload exceeds the {limit}-byte limit")
        stream = environ.get("wsgi.input")
        body = stream.read(length) if stream is not None and length else b""
        if len(body) > limit:  # defensive: lying Content-Length
            raise ApiError(413, f"upload exceeds the {limit}-byte limit")
        return body

    # -- handlers ---------------------------------------------------------
    def index(self, environ, query):
        return 200, {
            "service": "Network Log Analyser API",
            "version": __version__,
            "endpoints": [
                "GET /health", "POST /analyze", "GET /findings",
                "GET /findings/{id}", "GET /stats", "GET /openapi.json",
            ],
            "rules": list(ALL_RULE_IDS),
            "note": "No authentication: bind to localhost or use a "
                    "reverse proxy with auth/TLS.",
        }

    def health(self, environ, query):
        stats = self.deps.storage.stats()
        return 200, asdict(HealthResponse(
            status="ok", version=__version__,
            total_runs=stats["total_runs"], total_events=stats["total_events"],
            total_findings=stats["total_findings"]))

    def openapi(self, environ, query):
        """A small OpenAPI-flavoured description of the route table."""
        paths = {
            "/health": {"get": {"summary": "Liveness probe"}},
            "/analyze": {"post": {
                "summary": "Analyse uploaded log text and store findings",
                "requestBody": {"content": {
                    "application/json": {"schema": {
                        "type": "object", "required": ["log_text"],
                        "properties": {
                            "log_text": {"type": "string"},
                            "format": {"enum": list(FORMATS)},
                            "year": {"type": "integer"},
                            "source": {"type": "string"}}}},
                    "text/plain": {"schema": {"type": "string"}}}}}},
            "/findings": {"get": {
                "summary": "List stored findings",
                "parameters": [
                    {"name": name, "in": "query"}
                    for name in ("severity", "rule", "ip", "user",
                                 "min_score", "limit", "offset")]}},
            "/findings/{id}": {"get": {"summary": "One stored finding"}},
            "/stats": {"get": {"summary": "Aggregate stored counts"}},
        }
        return 200, {"openapi": "3.0.0",
                     "info": {"title": "Network Log Analyser API",
                              "version": __version__},
                     "paths": paths}

    def analyze(self, environ, query):
        content_type = (environ.get("CONTENT_TYPE") or "").split(";")[0].strip()
        body = self._read_body(environ)
        if not body:
            raise ApiError(422, "request body is empty")
        if content_type in ("application/json", ""):
            try:
                data = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise ApiError(400, "request body is not valid JSON") from None
            request = AnalyzeRequest.from_dict(data)
        elif content_type == "text/plain":
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                raise ApiError(400, "log text must be UTF-8") from None
            year = query.get("year")
            request = AnalyzeRequest.from_dict({
                "log_text": text,
                "format": query.get("format", "auto"),
                "year": int(year) if year and year.isdigit() else None,
                "source": query.get("source", "api-upload"),
            })
        else:
            raise ApiError(415, "use application/json or text/plain")

        try:
            events = parse_lines(request.log_text.splitlines(),
                                 fmt=request.format, year=request.year)
        except ValueError as exc:
            raise ApiError(422, str(exc)) from None
        findings = run_all_detectors(events, self.deps.config)
        stored = self.deps.storage.store_analysis(
            events, findings, source=request.source)
        if self.deps.config.retention_days:
            self.deps.storage.cleanup(self.deps.config.retention_days)
        stored_findings = self.deps.storage.query_findings(
            run_id=stored["run_id"], limit=1000)
        response = AnalyzeResponse(
            run_id=stored["run_id"], source=request.source,
            summary=summarise(events, findings), findings=stored_findings)
        return 201, asdict(response)

    def list_findings(self, environ, query):
        severity = query.get("severity")
        if severity is not None and severity not in SEVERITIES:
            raise ApiError(422, f"severity must be one of "
                                f"{', '.join(SEVERITIES)}")
        try:
            min_score = (int(query["min_score"])
                         if "min_score" in query else None)
            limit = int(query.get("limit", 100))
            offset = int(query.get("offset", 0))
        except ValueError:
            raise ApiError(422, "min_score, limit and offset must be "
                                "integers") from None
        if not 1 <= limit <= 1000 or offset < 0:
            raise ApiError(422, "limit must be 1-1000 and offset >= 0")
        if min_score is not None and not 0 <= min_score <= 100:
            raise ApiError(422, "min_score must be 0-100")
        filters = {"severity": severity, "rule_id": query.get("rule"),
                   "ip": query.get("ip"), "user": query.get("user"),
                   "min_score": min_score}
        total = self.deps.storage.count_findings(**filters)
        findings = self.deps.storage.query_findings(
            **filters, limit=limit, offset=offset)
        return 200, asdict(FindingsResponse(
            total=total, limit=limit, offset=offset, findings=findings))

    def get_finding(self, environ, query, finding_id: str):
        finding = self.deps.storage.get_finding(int(finding_id))
        if finding is None:
            raise ApiError(404, f"finding {finding_id} not found")
        return 200, finding

    def stats(self, environ, query):
        return 200, self.deps.storage.stats()


def create_app(config: Optional[AppConfig] = None,
               storage: Optional[Storage] = None) -> AnalyzerAPI:
    """Application factory (the ``app = FastAPI()`` equivalent)."""
    return AnalyzerAPI(get_dependencies(config=config, storage=storage))


# Default application for WSGI servers (gunicorn analyzer.api:application).
# Honours ANALYZER_CONFIG / ANALYZER_DB from the environment.
application = create_app(config=resolve_config())


def serve(host: str, port: int, config: Optional[AppConfig] = None) -> None:
    """Run the API with the stdlib WSGI server (blocking)."""
    app = create_app(config=config)
    with make_server(host, port, app) as server:
        print(f"Network Log Analyser API {__version__} listening on "
              f"http://{host}:{port} (Ctrl+C to stop)")
        server.serve_forever()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="network-log-analyser-api",
        description="Run the Network Log Analyser REST API (stdlib WSGI).")
    parser.add_argument("--host", default=None,
                        help="bind host (default: config / 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None,
                        help="bind port (default: config / 8000)")
    parser.add_argument("--db", default=None,
                        help="SQLite database path (default: config / "
                             "ANALYZER_DB / in-memory)")
    parser.add_argument("--config", default=None,
                        help="path to a .toml or .json config file")
    args = parser.parse_args(argv)
    config = resolve_config(args.config)
    if args.db:
        config.database_path = args.db
    host = args.host or config.api_host
    port = args.port or config.api_port
    try:
        serve(host, port, config=config)
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
