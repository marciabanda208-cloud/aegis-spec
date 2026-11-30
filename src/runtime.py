"""Shared request binding, rejection contract, and short-lived SQLite transactions."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, NotRequired, TypedDict, cast

if TYPE_CHECKING:
    from .architecture.boundary_controls import BoundaryControls
    from .architecture.state_guard import StateGuard
    from .security.aegis_guard import SecurityContext


type SchemaSpec = str | dict[str, SchemaSpec] | list[SchemaSpec]


class AccessPolicy(TypedDict):
    policy_mode: str
    tenant_isolation: bool
    token_binding: str


class PayloadPolicy(TypedDict):
    max_bytes: int
    max_depth: int
    schemas: dict[str, dict[str, SchemaSpec]]


class EgressPolicy(TypedDict):
    profiles: dict[str, list[str]]
    max_response_bytes: int
    socket_timeout_seconds: int
    max_concurrent: int
    max_requests_per_minute: int


class BoundaryPolicy(TypedDict):
    endpoint_target: EgressPolicy
    nested_payload: PayloadPolicy


class StatePolicy(TypedDict):
    max_receipts_per_tenant: NotRequired[int]
    allowed_transitions: list[str]
    idempotency_ttl_seconds: int


class Policy(TypedDict):
    aegis_guard: AccessPolicy
    boundary_controls: BoundaryPolicy
    state_guard: StatePolicy


class Rejection(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


def read_policy(path: str | Path | None = None) -> Policy:
    source = Path(path) if path is not None else Path(__file__).with_name("aegis_policy.json")
    return cast(Policy, json.loads(source.read_text(encoding="utf-8")))


def positive_integer(value: object, name: str) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"{name} must be a positive integer")
    return value


@contextmanager
def transaction(database: Path, *, write: bool = False) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(database, timeout=5, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield conn
        conn.commit()
    except sqlite3.OperationalError as error:
        base_code = getattr(error, "sqlite_errorcode", 0) & 255
        if base_code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            raise Rejection(503, "store_busy") from error
        raise
    finally:
        conn.close()  # Closing rolls back any uncommitted transaction.


@dataclass(frozen=True, slots=True)
class Request:
    identity: "SecurityContext"
    boundaries: "BoundaryControls"
    states: "StateGuard"


_request = ContextVar[Request]("aegis_request")


@contextmanager
def bind_request(request: Request) -> Iterator[None]:
    token = _request.set(request)
    try:
        yield
    finally:
        _request.reset(token)


def current_request() -> Request:
    try:
        return _request.get()
    except LookupError:
        raise Rejection(401, "request_context_required") from None
