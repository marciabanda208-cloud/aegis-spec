"""WSGI entry point. The trusted host constructs the app and provisions bearer sessions."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import asdict
from http import HTTPStatus
from pathlib import Path
from typing import TYPE_CHECKING
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

if TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse, WSGIEnvironment

from .architecture.boundary_controls import BoundaryControls, validate_ingress
from .architecture.state_guard import (
    ENTITY_ID,
    StateGuard,
    TransitionResult,
    transition_state,
)
from .runtime import Rejection, Request, bind_request, read_policy
from .security.aegis_guard import SessionGuard

_ROUTES = (
    ("POST", re.compile(r"/entities"), "entity.create", "create"),
    ("GET", re.compile(rf"/entities/(?P<entity_id>{ENTITY_ID.pattern})"), "entity.read", None),
    ("POST", re.compile(rf"/entities/(?P<entity_id>{ENTITY_ID.pattern})/transitions"),
     "entity.transition", "transition"),
)
_MEDIA = {"application/json": "json", "application/x-www-form-urlencoded": "form"}


def _payload(environ: WSGIEnvironment, schema: str, limit: int) -> Mapping[str, object]:
    # The host supplies decoded HTTP framing via WSGI. Reject ambiguous or unsupported framing.
    if environ.get("HTTP_TRANSFER_ENCODING") or environ.get("HTTP_CONTENT_ENCODING", "identity") != "identity":
        raise Rejection(400, "unsupported_encoding")
    length = environ.get("CONTENT_LENGTH") or ""
    if not re.fullmatch(r"[0-9]{1,18}", length):
        raise Rejection(411, "content_length_required")
    size = int(length)
    if size > limit:
        raise Rejection(413, "payload_too_large")
    parts = [s.strip().lower() for s in environ.get("CONTENT_TYPE", "").split(";")]
    encoding = _MEDIA.get(parts[0])
    if encoding is None or parts[1:] not in ([], ["charset=utf-8"]):
        raise Rejection(415, "unsupported_media_type")
    raw = environ["wsgi.input"].read(size)
    if len(raw) != size:
        raise Rejection(400, "incomplete_payload")
    return validate_ingress(raw, f"{schema}.{encoding}").fields


class AegisApplication:
    def __init__(self, database: str | Path, policy_path: str | Path | None = None) -> None:
        if not database or str(database) == ":memory:":
            raise ValueError("A shared local SQLite file is required")
        path = Path(database).resolve()
        policy = read_policy(policy_path)
        self.boundaries = BoundaryControls(policy["boundary_controls"])
        self.sessions = SessionGuard(path, policy["aegis_guard"])
        self.states = StateGuard(path, policy["state_guard"])

    def dispatch(self, environ: WSGIEnvironment) -> tuple[int, TransitionResult]:
        path = environ.get("PATH_INFO", "")
        for method, pattern, scope, schema in _ROUTES:
            match = pattern.fullmatch(path)
            if match is None or method != environ.get("REQUEST_METHOD"):
                continue
            identity = self.sessions.authorize(environ.get("HTTP_AUTHORIZATION"), scope)
            with bind_request(Request(identity, self.boundaries, self.states)):
                if schema is None:
                    if (environ.get("CONTENT_LENGTH") not in (None, "", "0")
                            or environ.get("HTTP_TRANSFER_ENCODING")):
                        raise Rejection(400, "unexpected_body")
                    return 200, self.states.read(identity, match["entity_id"])
                dto = _payload(environ, schema, self.boundaries.max_bytes)
                if scope == "entity.create":
                    return 201, self.states.create(identity, dto["entity_id"])
                version, state = dto["expected_version"], dto["next_state"]
                if type(version) is not int or not isinstance(state, str):
                    raise Rejection(400, "invalid_payload")
                result = transition_state(match["entity_id"], version, state,
                                          environ.get("HTTP_IDEMPOTENCY_KEY", ""))
                return 200, result
        raise Rejection(404, "route_not_found")

    def __call__(self, environ: WSGIEnvironment, start_response: StartResponse) -> list[bytes]:
        try:
            status, result = self.dispatch(environ)
            data = asdict(result)
        except Rejection as error:
            status, data = error.status, {"error": error.code}
        body = json.dumps(data, separators=(",", ":")).encode("utf-8")
        headers = [("Content-Type", "application/json"), ("Content-Length", str(len(body))),
                   ("Cache-Control", "no-store")]
        if status == 401:
            headers.append(("WWW-Authenticate", "Bearer"))
        start_response(f"{status} {HTTPStatus(status).phrase}", headers)
        return [body]


class _BenchmarkHandler(WSGIRequestHandler):
    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        # Benchmark inputs may contain identifiers in paths or query strings.
        return


def open_local_benchmark(app: AegisApplication) -> WSGIServer:
    """Return a caller-managed WSGI server on an ephemeral IPv4 loopback port."""
    return make_server("127.0.0.1", 0, app, handler_class=_BenchmarkHandler)
