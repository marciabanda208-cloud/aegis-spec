import io
import json
import socket
import ssl
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

from src.architecture.boundary_controls import BoundaryControls, safe_fetch
from src.runtime import Rejection, Request, bind_request, read_policy
from src.security.aegis_guard import SecurityContext


def controls(**limits):
    config = read_policy()["boundary_controls"]
    config["nested_payload"]["schemas"]["nested"] = {"items": [{"label": "string", "active": "boolean"}]}
    config["endpoint_target"].update(profiles={"docs": ["docs.example"]}, **limits)
    return BoundaryControls(config)


class IngressTests(unittest.TestCase):
    def setUp(self):
        self.gate = controls()

    def test_allowed_nested_fields_are_immutable(self):
        data = {"items": [{"label": '[{literal}]"', "active": True}]}
        fields = self.gate.validate_ingress(json.dumps(data).encode(), "nested.json").fields
        self.assertEqual(fields["items"][0]["label"], data["items"][0]["label"])
        with self.assertRaises(TypeError):
            fields["items"][0]["active"] = False
        with self.assertRaises(TypeError):
            fields["items"] = ()

    def test_strict_json(self):
        invalid = [
            ("nested.json", b'{"items":[{"label":"x","active":true,"extra":0}]}'),
            ("nested.json", b'{"items":[{"label":"x","active":1}]}'),
            ("nested.json", b'{"items":{}}'), ("create.json", b'{"entity_id":null}'),
            ("create.json", b'{"entity_id":"x","entity_id":"y"}'),
            ("create.json", b'{"entity_id":"\\ud800"}'), ("create.json", b'\xff'),
            ("create.json", b"{}"), ("create.json", b'{"entity_id":"a"} trailing'),
            ("transition.json", b'{"expected_version":"0","next_state":"VERIFIED"}'),
            ("missing.json", b"{}"), ("create.xml", b"{}"),
        ]
        for schema, raw in invalid:
            with self.subTest(raw=raw), self.assertRaises(Rejection):
                self.gate.validate_ingress(raw, schema)

    def test_depth_checked_before_decoder_and_byte_limit(self):
        raw = b"[" * 9 + b"]" * 9
        with patch("src.architecture.boundary_controls.json.loads", side_effect=AssertionError), \
                self.assertRaisesRegex(Rejection, "invalid_payload"):
            self.gate.validate_ingress(raw, "nested.json")
        with self.assertRaisesRegex(Rejection, "payload_too_large"):
            self.gate.validate_ingress(b" " * 16385, "create.json")

    def test_forms_reject_duplicate_unknown_malformed_and_mistyped_fields(self):
        for raw in (b"entity_id=a&entity_id=b", b"tenant=x", b"entity_id=%FF", b"entity_id=%G0",
                    b"entity_id", b"entity_id%5Bx%5D=a"):
            with self.subTest(raw=raw), self.assertRaises(Rejection):
                self.gate.validate_ingress(raw, "create.form")
        for value in (b"true", b"1.0", b"01", b"01abc", b"%5B0%5D"):
            with self.subTest(value=value), self.assertRaises(Rejection):
                self.gate.validate_ingress(b"expected_version=" + value + b"&next_state=VERIFIED", "transition.form")


PUBLIC = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 443))
URL = "https://docs.example/research?q=1"


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.broker = controls()
        resolver = patch("src.architecture.boundary_controls.socket.getaddrinfo", return_value=[PUBLIC])
        self.resolve = resolver.start()
        self.addCleanup(resolver.stop)
        sockets = patch("src.architecture.boundary_controls.socket.socket")
        self.sockets = sockets.start()
        self.addCleanup(sockets.stop)

    def mock_response(self, wire):
        tls_socket = MagicMock()
        tls_socket.makefile.return_value = io.BytesIO(wire)
        wrapper = patch.object(self.broker._tls, "wrap_socket", return_value=tls_socket)
        tls = wrapper.start()
        self.addCleanup(wrapper.stop)
        return tls, tls_socket

    def test_only_exact_https_origin_is_admitted_before_dns(self):
        for url in ("http://docs.example/", "https://other.example/", "https://sub.docs.example/",
                    "https://docs.example:444/", "https://user@docs.example/", "https://127.0.0.1/",
                    "https://docs.example/#section", "https://docs.example/hello world"):
            with self.subTest(url=url), self.assertRaisesRegex(Rejection, "egress_denied"):
                self.broker.safe_fetch(url, "docs")
        with self.assertRaisesRegex(Rejection, "egress_denied"):
            self.broker.safe_fetch(URL, "unconfigured")
        self.resolve.assert_not_called()
        self.sockets.assert_not_called()

    def test_all_dns_answers_checked_before_connect(self):
        for ip in ("127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.0.1", "224.0.0.1",
                   "0.0.0.0", "192.0.2.1", "::1", "fd00::1", "ff02::1", "fe80::1",
                   "::ffff:127.0.0.1", "64:ff9b::1", "2002::1"):
            family = socket.AF_INET6 if ":" in ip else socket.AF_INET
            addr = (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443)
            self.resolve.return_value = [PUBLIC, (family, socket.SOCK_STREAM, 6, "", addr)]
            with self.subTest(ip=ip), self.assertRaisesRegex(Rejection, "egress_denied"):
                self.broker.safe_fetch(URL, "docs")
        self.sockets.assert_not_called()

    def test_public_address_is_pinned_and_origin_identity_preserved(self):
        tls, stream = self.mock_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        identity = SecurityContext("tester", "one", {"entity.read"})
        with bind_request(Request(identity, self.broker, None)):
            response = safe_fetch(URL, "docs")
        self.assertEqual((response.status, response.body), (200, b"ok"))
        self.resolve.assert_called_once_with("docs.example.", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        raw = self.sockets.return_value.__enter__.return_value
        raw.connect.assert_called_once_with(PUBLIC[-1])
        tls.assert_called_once_with(raw, server_hostname="docs.example")
        self.assertTrue(self.broker._tls.check_hostname)
        self.assertEqual(self.broker._tls.verify_mode, ssl.CERT_REQUIRED)
        sent = stream.sendall.call_args.args[0]
        self.assertIn(b"GET /research?q=1 HTTP/1.1\r\n", sent)
        self.assertIn(b"Host: docs.example\r\n", sent)
        self.assertNotIn(b"Authorization:", sent)

    def test_redirect_is_terminal(self):
        self.mock_response(b"HTTP/1.1 302 Found\r\nLocation: https://docs.example/other\r\n\r\n")
        with self.assertRaisesRegex(Rejection, "egress_redirect_denied"):
            self.broker.safe_fetch(URL, "docs")
        self.assertEqual(self.resolve.call_count, 1)
        self.assertEqual(self.sockets.call_count, 1)

    def test_bounded_response_even_without_length(self):
        self.broker = controls(max_response_bytes=2)
        for header, body, error in [(b"", b"abc", "too_large"),
                                    (b"Content-Length: 3\r\n", b"abc", "too_large"),
                                    (b"Content-Length: 2\r\n", b"a", "incomplete")]:
            self.mock_response(b"HTTP/1.1 200 OK\r\n" + header + b"\r\n" + body)
            with self.subTest(header=header), self.assertRaisesRegex(Rejection, error):
                self.broker.safe_fetch(URL, "docs")

    def test_rate_limit_and_dns_failure_release(self):
        self.broker = controls(max_requests_per_minute=1, max_concurrent=1)
        self.resolve.side_effect = socket.gaierror()
        with patch("src.architecture.boundary_controls.time.monotonic", return_value=0):
            with self.assertRaisesRegex(Rejection, "egress_unavailable"):
                self.broker.safe_fetch(URL, "docs")
        with patch("src.architecture.boundary_controls.time.monotonic", return_value=59):
            with self.assertRaisesRegex(Rejection, "egress_limit"):
                self.broker.safe_fetch(URL, "docs")
        with patch("src.architecture.boundary_controls.time.monotonic", return_value=60):
            with self.assertRaisesRegex(Rejection, "egress_unavailable"):
                self.broker.safe_fetch(URL, "docs")
        self.assertEqual(self.resolve.call_count, 2)

    def test_concurrent_limit_applies_before_resolution(self):
        self.broker = controls(max_concurrent=1)
        started, release = threading.Event(), threading.Event()

        def resolving(*args, **kwargs):
            started.set()
            release.wait(5)
            return []

        self.resolve.side_effect = resolving
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(self.broker.safe_fetch, URL, "docs")
            try:
                self.assertTrue(started.wait(5))
                with self.assertRaisesRegex(Rejection, "egress_limit"):
                    self.broker.safe_fetch(URL, "docs")
            finally:
                release.set()
            with self.assertRaisesRegex(Rejection, "egress_unavailable"):
                first.result()
        self.resolve.assert_called_once()
