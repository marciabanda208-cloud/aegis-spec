"""Tenant-owned entities and durable, principal-scoped idempotency receipts."""

import hashlib
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from ..runtime import (
    Rejection,
    StatePolicy,
    current_request,
    positive_integer,
    transaction,
)
from ..security.aegis_guard import SecurityContext, enforce_policy

ENTITY_ID = re.compile(r"[a-zA-Z0-9_-]{1,128}")
_KEY = re.compile(r"[a-zA-Z0-9._~-]{1,128}")
_EDGES = {"PENDING->VERIFIED", "VERIFIED->SETTLED"}


@dataclass(frozen=True, slots=True)
class TransitionResult:
    entity_id: str
    version: int
    state: str


def _entity_id(value: object) -> str:
    if type(value) is not str or not ENTITY_ID.fullmatch(value):
        raise Rejection(400, "invalid_entity_id")
    return value


def _owned(conn: sqlite3.Connection, tenant: str, entity_id: str) -> TransitionResult:
    row = conn.execute(
        "SELECT version, state FROM entities WHERE tenant = ? AND entity_id = ?", (tenant, entity_id)
    ).fetchone()
    if row is None:
        raise Rejection(404, "entity_not_found")
    return TransitionResult(entity_id, row["version"], row["state"])


class StateGuard:
    def __init__(self, database: Path, policy: StatePolicy) -> None:
        self.database = database
        self.ttl = positive_integer(policy["idempotency_ttl_seconds"], "idempotency TTL")
        self.receipt_limit = positive_integer(policy.get("max_receipts_per_tenant", 4096), "receipt limit")
        self.edges = frozenset(policy["allowed_transitions"])
        if self.edges != _EDGES:
            raise ValueError("Unsupported transition policy")
        with transaction(database, write=True) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS entities (
                tenant TEXT NOT NULL, entity_id TEXT NOT NULL, version INTEGER NOT NULL,
                state TEXT NOT NULL, PRIMARY KEY (tenant, entity_id))""")
            conn.execute("""CREATE TABLE IF NOT EXISTS receipts (
                tenant TEXT NOT NULL, subject TEXT NOT NULL, key_digest BLOB NOT NULL,
                entity_id TEXT NOT NULL, expected INTEGER NOT NULL, requested TEXT NOT NULL,
                error TEXT, result_version INTEGER NOT NULL, result_state TEXT NOT NULL,
                expires_at REAL NOT NULL, PRIMARY KEY (tenant, subject, key_digest))""")
            conn.execute("CREATE INDEX IF NOT EXISTS receipt_expiry ON receipts(expires_at)")

    def create(self, identity: SecurityContext, entity_id: object) -> TransitionResult:
        enforce_policy(identity, "entity.create").require()
        entity_id = _entity_id(entity_id)
        with transaction(self.database, write=True) as conn:
            inserted = conn.execute("""INSERT INTO entities VALUES (?, ?, 0, 'PENDING')
                ON CONFLICT(tenant, entity_id) DO NOTHING""", (identity.tenant_id, entity_id))
            if inserted.rowcount != 1:
                raise Rejection(409, "entity_exists")
        return TransitionResult(entity_id, 0, "PENDING")

    def read(self, identity: SecurityContext, entity_id: str) -> TransitionResult:
        enforce_policy(identity, "entity.read").require()
        entity_id = _entity_id(entity_id)
        with transaction(self.database) as conn:
            return _owned(conn, identity.tenant_id, entity_id)

    def transition(self, identity: SecurityContext, entity_id: str, expected_version: object,
                   next_state: object, idempotency_key: object) -> TransitionResult:
        enforce_policy(identity, "entity.transition").require()
        entity_id = _entity_id(entity_id)
        if type(expected_version) is not int or not 0 <= expected_version < 2**63 - 1:
            raise Rejection(400, "invalid_version")
        if type(next_state) is not str or next_state not in ("PENDING", "VERIFIED", "SETTLED"):
            raise Rejection(400, "unknown_state")
        if type(idempotency_key) is not str or not _KEY.fullmatch(idempotency_key):
            raise Rejection(400, "invalid_idempotency_key")
        digest = hashlib.sha256(idempotency_key.encode("ascii")).digest()
        principal_key = (identity.tenant_id, identity.subject_id, digest)
        operation = (entity_id, expected_version, next_state)
        with transaction(self.database, write=True) as conn:
            current = _owned(conn, identity.tenant_id, entity_id)
            now = time.time()
            conn.execute("DELETE FROM receipts WHERE expires_at <= ?", (now,))
            receipt = conn.execute("""SELECT * FROM receipts
                WHERE tenant = ? AND subject = ? AND key_digest = ?""", principal_key).fetchone()
            if receipt is not None:
                if operation != (receipt["entity_id"], receipt["expected"], receipt["requested"]):
                    raise Rejection(409, "idempotency_key_conflict")
                error = receipt["error"]
                result = TransitionResult(entity_id, receipt["result_version"], receipt["result_state"])
            else:
                full = conn.execute("""SELECT 1 FROM receipts WHERE tenant = ?
                    LIMIT 1 OFFSET ?""", (identity.tenant_id, self.receipt_limit - 1)).fetchone()
                if full:
                    raise Rejection(429, "tenant_receipt_limit")
                result = current
                if current.version != expected_version:
                    error = "version_conflict"
                elif f"{current.state}->{next_state}" not in self.edges:
                    error = "invalid_transition"
                else:
                    changed = conn.execute("""UPDATE entities SET state = ?, version = version + 1
                        WHERE tenant = ? AND entity_id = ? AND version = ? AND state = ?""",
                        (next_state, identity.tenant_id, entity_id, expected_version, current.state))
                    if changed.rowcount != 1:
                        raise RuntimeError("State fence lost while holding the write transaction")
                    result = TransitionResult(entity_id, expected_version + 1, next_state)
                    error = None
                conn.execute("INSERT INTO receipts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                             (*principal_key, *operation, error, result.version, result.state, now + self.ttl))
        # Deterministic conflicts have a committed receipt, just like successful transitions.
        if error is not None:
            raise Rejection(409, error)
        return result


def transition_state(entity_id: str, expected_version: int, next_state: str,
                     idempotency_key: str) -> TransitionResult:
    request = current_request()
    return request.states.transition(request.identity, entity_id, expected_version, next_state, idempotency_key)
