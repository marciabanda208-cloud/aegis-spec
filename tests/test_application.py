from __future__ import annotations

import http.client
import io
import json
import sqlite3
import tempfile
import unittest
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from _typeshed.wsgi import WSGIEnvironment

from threading import Barrier, Thread
from unittest.mock import Mock, patch

from src.application import AegisApplication, open_local_benchmark
from src.architecture.state_guard import transition_state
from src.runtime import Rejection
from src.security.aegis_guard import SecurityContext, enforce_policy

Reply = tuple[int, dict[str, object]]
SCOPES = {"entity.create", "entity.read", "entity.transition"}


class ApplicationTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = Path(directory.name) / "bench.db"
        self.app = AegisApplication(self.database)
        self.token = self.issue("alice", "one")

    def issue(self, subject: str, tenant: str, scopes: AbstractSet[str] = SCOPES) -> str:
        return self.app.sessions.issue(SecurityContext(subject, tenant, scopes), 3600)

    def call(self, method: str, path: str, payload: object = None, *, token: str | None = None,
             app: AegisApplication | None = None, media: str = "application/json",
             key: str | None = None, extra: Mapping[str, object] | None = None) -> Reply:
        if payload is None:
            raw = b""
        elif isinstance(payload, bytes):
            raw = payload
        else:
            raw = json.dumps(payload).encode()
        env: WSGIEnvironment = {"REQUEST_METHOD": method, "PATH_INFO": path, "wsgi.input": io.BytesIO(raw),
               "CONTENT_TYPE": media, "CONTENT_LENGTH": str(len(raw)),
               "HTTP_AUTHORIZATION": "Bearer " + (self.token if token is None else token)}
        if key is not None:
            env["HTTP_IDEMPOTENCY_KEY"] = key
        env.update(extra or {})
        start = Mock()
        data = b"".join((app or self.app)(env, start))
        return int(start.call_args.args[0].split()[0]), cast(dict[str, object], json.loads(data))

    def create(self, entity: str = "item", *, token: str | None = None, media: str = "application/json", **headers: object) -> Reply:
        return self.call("POST", "/entities", {"entity_id": entity}, token=token, media=media, extra=headers)

    def change(self, version: int = 0, state: str = "VERIFIED", key: str | None = "req",
               entity: str = "item", *, token: str | None = None, app: AegisApplication | None = None) -> Reply:
        return self.call("POST", f"/entities/{entity}/transitions",
                         {"expected_version": version, "next_state": state}, key=key, token=token, app=app)

    def test_happy_path_and_terminal_state(self) -> None:
        self.assertEqual(self.create(), (201, {"entity_id": "item", "state": "PENDING", "version": 0}))
        self.assertEqual(self.create()[0], 409)
        self.assertEqual(self.change()[1]["version"], 1)
        settled = self.change(1, "SETTLED", "req2")
        self.assertEqual(settled, (200, {"entity_id": "item", "state": "SETTLED", "version": 2}))
        self.assertEqual(self.call("GET", "/entities/item"), settled)
        self.assertEqual(self.change(2, "VERIFIED", "req3"), (409, {"error": "invalid_transition"}))

    def test_authentication_and_policy_before_body_or_controller(self) -> None:
        unreadable = Mock()
        unreadable.read.side_effect = AssertionError("Unauthorised request reached the payload reader")
        other = self.issue("bob", "one", {"entity.read", "*"})
        for token, status in [(other, 403), ("", 401), ("A" * 43, 401)]:
            self.assertEqual(self.create(token=token, **{"wsgi.input": unreadable})[0], status)
        self.assertEqual(self.call("POST", "/undeclared", token=other)[0], 404)
        self.app.sessions.revoke(self.token)
        self.assertEqual(self.create()[0], 401)
        with patch("src.security.aegis_guard.time.time", return_value=100):
            expired = self.issue("old", "one")
        with patch("src.security.aegis_guard.time.time", return_value=3700):
            self.assertEqual(self.create(token=expired)[0], 401)

    def test_policy_and_request_context_are_immutable_or_scoped(self) -> None:
        scopes = {"entity.read"}
        identity = SecurityContext("person", "one", scopes)
        scopes.add("entity.transition")
        self.assertFalse(enforce_policy(identity, "entity.transition").allowed)
        self.assertFalse(enforce_policy(identity, "").allowed)
        field_name = "tenant_id"
        with self.assertRaises(FrozenInstanceError):
            setattr(identity, field_name, "two")
        self.create()
        with self.assertRaisesRegex(Rejection, "request_context_required"):
            transition_state("item", 0, "VERIFIED", "req")

    def test_cross_tenant_reads_writes_creation_and_replay(self) -> None:
        other = self.issue("alice", "two")
        self.create()
        self.change()
        hidden = (404, {"error": "entity_not_found"})
        self.assertEqual(self.call("GET", "/entities/item", token=other, extra={"HTTP_X_TENANT_ID": "one"}), hidden)
        self.assertEqual(self.change(token=other), hidden)
        self.assertEqual(self.create(token=other)[0], 201)
        self.assertEqual(self.change(token=other)[0], 200)
        reader = self.issue("alice", "one", {"entity.read"})
        self.assertEqual(self.change(token=reader)[0], 403)
        second_writer = self.issue("bob", "one")
        self.assertEqual(self.change(token=second_writer), (409, {"error": "version_conflict"}))

    def test_replay_survives_restart_and_later_transition(self) -> None:
        self.create()
        first = self.change()
        self.change(1, "SETTLED", "next")
        other_app = AegisApplication(self.database)
        self.assertEqual(self.change(app=other_app), first)
        self.assertEqual(self.change(1, "SETTLED", app=other_app), (409, {"error": "idempotency_key_conflict"}))
        self.create("second")
        self.assertEqual(self.change(entity="second"), (409, {"error": "idempotency_key_conflict"}))

    def test_cached_conflict_and_exact_ttl_boundary(self) -> None:
        self.create()
        with patch("time.time", return_value=10):
            failed = self.change(1, "SETTLED", "later")
            self.assertEqual(failed, (409, {"error": "version_conflict"}))
            self.assertEqual(self.change()[0], 200)
        with patch("time.time", return_value=3609):
            self.assertEqual(self.change(1, "SETTLED", "later"), failed)
        with patch("time.time", return_value=3610):
            self.assertEqual(self.change(1, "SETTLED", "later")[1]["version"], 2)
            self.assertEqual(self.change(), (409, {"error": "version_conflict"}))

    def test_invalid_transition_does_not_advance_version(self) -> None:
        self.create()
        self.assertEqual(self.change(0, "SETTLED", "skip"), (409, {"error": "invalid_transition"}))
        self.assertEqual(self.change(key=None)[0], 400)
        self.assertEqual(self.change(version=True)[0], 400)
        self.assertEqual(self.change(version=2**64)[0], 400)
        self.assertEqual(self.change()[1]["version"], 1)

    def test_concurrent_fences_and_retries_across_app_instances(self) -> None:
        workers = 12
        apps = [AegisApplication(self.database) for _ in range(workers)]
        for same_key in (False, True):
            entity = str(same_key)
            self.create(entity)
            barrier = Barrier(workers)

            def attempt(index: int, barrier: Barrier = barrier, same_key: bool = same_key, entity: str = entity) -> Reply:
                barrier.wait(timeout=10)
                key = "shared" if same_key else f"key-{index}"
                return self.change(key=key, entity=entity, app=apps[index])

            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(attempt, range(workers)))
            self.assertEqual(sum(s == 200 for s, _ in results), workers if same_key else 1)
            for status, data in results:
                if status != 200:
                    self.assertEqual((status, data), (409, {"error": "version_conflict"}))
            self.assertEqual(self.call("GET", f"/entities/{entity}")[1]["version"], 1)

    def test_receipt_failure_rolls_back_entity_update(self) -> None:
        self.create()
        # Fault injection at the second write in the same transaction.
        conn = sqlite3.connect(self.database)
        self.addCleanup(conn.close)
        conn.execute("""CREATE TRIGGER receipt_fault BEFORE INSERT ON receipts
                        BEGIN SELECT RAISE(ABORT, 'test failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.change()
        self.assertEqual(self.call("GET", "/entities/item")[1]["version"], 0)
        conn.execute("DROP TRIGGER receipt_fault")
        self.assertEqual(self.change()[1]["version"], 1)

    def test_http_body_contract_and_urlencoded_form(self) -> None:
        form = "application/x-www-form-urlencoded"
        self.assertEqual(self.call("POST", "/entities", b"entity_id=item", media=form)[0], 201)
        result = self.call("POST", "/entities/item/transitions", b"expected_version=0&next_state=VERIFIED",
                           key="form-key", media=form)
        self.assertEqual(result[1]["version"], 1)
        self.assertEqual(self.create(CONTENT_LENGTH="20000")[0], 413)
        self.assertEqual(self.create(CONTENT_LENGTH="")[0], 411)
        self.assertEqual(self.create(CONTENT_LENGTH="300")[0], 400)
        self.assertEqual(self.create(media="text/plain")[0], 415)
        self.assertEqual(self.create(HTTP_CONTENT_ENCODING="gzip")[0], 400)
        self.assertEqual(self.call("GET", "/entities/item", b"{}")[0], 400)
        self.assertEqual(self.call("POST", "/entities", {"entity_id":"x", "tenant_id":"two"})[0], 400)

    def test_unsupported_transfer_returns_before_body_read(self) -> None:
        stream = Mock()
        stream.read.side_effect = AssertionError("Unexpected stream read")
        self.assertEqual(self.create(HTTP_TRANSFER_ENCODING="chunked", **{"wsgi.input": stream})[0], 400)
        stream.read.assert_not_called()

    def test_capacity_preserves_replays_and_isolates_tenants(self) -> None:
        self.app.states.receipt_limit = 1
        self.create()
        first = self.change()
        self.assertEqual(self.change(1, "SETTLED", "fresh")[0], 429)
        self.assertEqual(self.change(), first)
        second = self.issue("bob", "other")
        self.create(token=second)
        self.assertEqual(self.change(token=second)[0], 200)

    def test_loopback_http_lifecycle(self) -> None:
        with open_local_benchmark(self.app) as server:
            address, port = server.server_address[:2]
            assert isinstance(address, str)
            self.assertEqual(address, "127.0.0.1")
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            thread.start()
            try:
                for method, path, body, key, expected_status, expected_state in (
                    ("POST", "/entities", {"entity_id": "item"}, None, 201, "PENDING"),
                    ("POST", "/entities/item/transitions",
                     {"expected_version": 0, "next_state": "VERIFIED"}, "k1", 200, "VERIFIED"),
                    ("POST", "/entities/item/transitions",
                     {"expected_version": 1, "next_state": "SETTLED"}, "k2", 200, "SETTLED"),
                    ("GET", "/entities/item", None, None, 200, "SETTLED"),
                ):
                    client = http.client.HTTPConnection(address, port, timeout=3)
                    headers = {"Authorization": "Bearer " + self.token, "Content-Type": "application/json"}
                    if key:
                        headers["Idempotency-Key"] = key
                    try:
                        client.request(method, path, body=json.dumps(body) if body else None, headers=headers)
                        with client.getresponse() as response:
                            self.assertEqual(response.status, expected_status)
                            self.assertEqual(json.load(response)["state"], expected_state)
                    finally:
                        client.close()
            finally:
                server.shutdown()
                thread.join()
