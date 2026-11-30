"""Server-issued bearer sessions. Issuance and revocation are trusted host operations."""

import hashlib
import json
import re
import secrets
import time
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path

from ..runtime import AccessPolicy, Rejection, positive_integer, transaction


@dataclass(frozen=True, slots=True)
class SecurityContext:
    subject_id: str
    tenant_id: str
    capabilities: AbstractSet[str]

    def __post_init__(self) -> None:
        if any(type(v) is not str or not v.strip() for v in (self.subject_id, self.tenant_id)):
            raise ValueError("A subject and tenant are required")
        if isinstance(self.capabilities, str):
            raise TypeError("Expected a collection of capabilities")
        scopes = frozenset(self.capabilities)
        if any(type(s) is not str or not s.strip() for s in scopes):
            raise ValueError("Invalid capability")
        object.__setattr__(self, "capabilities", scopes)


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool

    def require(self) -> None:
        if not self.allowed:
            raise Rejection(403, "capability_denied")


def enforce_policy(request_ctx: SecurityContext, required_scope: str) -> PolicyDecision:
    allowed = (isinstance(request_ctx, SecurityContext) and type(required_scope) is str
               and bool(required_scope) and required_scope in request_ctx.capabilities)
    return PolicyDecision(allowed)


def _digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


class SessionGuard:
    def __init__(self, database: Path, policy: AccessPolicy) -> None:
        if (policy.get("policy_mode") != "strict_deny" or policy.get("tenant_isolation") is not True
                or policy.get("token_binding") != "opaque_server_session"):
            raise ValueError("Unsupported access policy")
        self.database = database
        with transaction(database, write=True) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS sessions (
                digest BLOB PRIMARY KEY, subject TEXT NOT NULL, tenant TEXT NOT NULL,
                capabilities TEXT NOT NULL, expires_at REAL NOT NULL)""")
            conn.execute("CREATE INDEX IF NOT EXISTS session_expiry ON sessions(expires_at)")

    def issue(self, identity: SecurityContext, ttl_seconds: int) -> str:
        positive_integer(ttl_seconds, "session TTL")
        token = secrets.token_urlsafe(32)
        with transaction(self.database, write=True) as conn:
            now = time.time()
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
            conn.execute("INSERT INTO sessions VALUES (?, ?, ?, ?, ?)", (
                _digest(token), identity.subject_id, identity.tenant_id,
                json.dumps(sorted(identity.capabilities)), now + ttl_seconds))
        return token

    def revoke(self, token: str) -> None:
        with transaction(self.database, write=True) as conn:
            conn.execute("DELETE FROM sessions WHERE digest = ?", (_digest(token),))

    def authorize(self, authorization: str | None, required_scope: str) -> SecurityContext:
        match = re.fullmatch(r"Bearer ([A-Za-z0-9_-]{43})", authorization or "", re.IGNORECASE | re.ASCII)
        if not match:
            raise Rejection(401, "invalid_session")
        with transaction(self.database) as conn:
            row = conn.execute("SELECT * FROM sessions WHERE digest = ? AND expires_at > ?",
                               (_digest(match[1]), time.time())).fetchone()
        if row is None:
            raise Rejection(401, "invalid_session")
        identity = SecurityContext(row["subject"], row["tenant"], frozenset(json.loads(row["capabilities"])))
        enforce_policy(identity, required_scope).require()
        return identity
