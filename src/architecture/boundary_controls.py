"""Schema-bound input and exact-host, address-pinned HTTPS GET requests."""

import http.client
import ipaddress
import json
import math
import re
import socket
import ssl
import time
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from threading import Lock
from types import MappingProxyType
from typing import Never
from urllib.parse import parse_qsl, urlsplit

from ..runtime import (
    BoundaryPolicy,
    Rejection,
    SchemaSpec,
    current_request,
    positive_integer,
)

type Shape = str | Mapping[str, Shape] | tuple[Shape]
type Destination = tuple[socket.AddressFamily, tuple[str, int] | tuple[str, int, int, int]]


@dataclass(frozen=True, slots=True)
class ValidatedDTO:
    schema_id: str
    fields: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class BrokerResponse:
    status: int
    body: bytes


def _invalid() -> Never:
    raise Rejection(400, "invalid_payload")


def _unique_object(pairs: Iterable[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            _invalid()
        result[key] = value
    return result


_JSON_TOKEN = re.compile(r'["{}\[\]]')
_STRING_TAIL = re.compile(r'(?:[^"\\]++|\\[\s\S])*+"')


def _check_json_depth(text: str, maximum: int) -> None:
    """Count containers before recursive decoding. String contents cannot increase depth."""
    if text.count("[") + text.count("{") <= maximum:
        return
    depth = position = 0
    while token := _JSON_TOKEN.search(text, position):
        position = token.end()
        char = token[0]
        if char == '"':
            quoted = _STRING_TAIL.match(text, position)
            if quoted is None:
                _invalid()
            position = quoted.end()
        elif char in "[{":
            depth += 1
            if depth > maximum:
                _invalid()
        else:
            depth -= 1
            if depth < 0:
                _invalid()


def _compile_schema(shape: SchemaSpec) -> Shape:
    if isinstance(shape, dict):
        return MappingProxyType({key: _compile_schema(child) for key, child in shape.items()})
    if isinstance(shape, list) and len(shape) == 1:
        return (_compile_schema(shape[0]),)
    if isinstance(shape, str) and shape in ("string", "integer", "boolean", "number", "null"):
        return shape
    raise ValueError("Unsupported payload schema")


_SCALAR_TYPES = {"string": (str,), "integer": (int,), "number": (int, float),
               "boolean": (bool,), "null": (type(None),)}


def _fields(value: object, shape: Mapping[str, Shape], form: bool) -> Mapping[str, object]:
    if type(value) is not dict or value.keys() != shape.keys():
        _invalid()
    return MappingProxyType({k: _typed(value[k], s, form) for k, s in shape.items()})


def _typed(value: object, shape: Shape, form: bool) -> object:
    if isinstance(shape, Mapping):
        return _fields(value, shape, form)
    if isinstance(shape, tuple):
        if type(value) is not list:
            _invalid()
        return tuple(_typed(item, shape[0], form) for item in value)
    if form and shape != "string":
        # Forms have no native scalar types. Accept only a JSON scalar of the declared type.
        if not isinstance(value, str) or not re.fullmatch(r"[-+.0-9eE]+|true|false|null", value):
            _invalid()
        value = json.loads(value)
    if type(value) not in _SCALAR_TYPES[shape] or (type(value) is float and not math.isfinite(value)):
        _invalid()
    if isinstance(value, str):
        value.encode("utf-8")  # Reject unpaired surrogate escapes.
    return value


_HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                   r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_GLOBAL_V6 = ipaddress.ip_network("2000::/3")
_SPECIAL_V6 = tuple(map(ipaddress.ip_network, ("2001::/23", "2002::/16", "3fff::/20")))
_SPECIAL_V4 = tuple(map(ipaddress.ip_network, ("192.0.0.0/24", "192.88.99.0/24")))


def _public_address(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
        return False
    if ip.version == 4:
        return not any(ip in net for net in _SPECIAL_V4)
    return ip in _GLOBAL_V6 and not any(ip in net for net in _SPECIAL_V6)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, destination: Destination, timeout: int, tls: ssl.SSLContext) -> None:
        super().__init__(host, port=443, timeout=timeout, context=tls)
        self.destination = destination
        self.tls = tls
        self.socket_timeout = timeout

    def connect(self) -> None:
        family, sockaddr = self.destination
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(self.socket_timeout)
            raw.connect(sockaddr)
            # wrap_socket transfers the descriptor; verify the DNS hostname, not the numeric address.
            self.sock = self.tls.wrap_socket(raw, server_hostname=self.host)


class BoundaryControls:
    def __init__(self, config: BoundaryPolicy) -> None:
        ingress = config["nested_payload"]
        self.max_bytes = positive_integer(ingress["max_bytes"], "max_bytes")
        self.max_depth = positive_integer(ingress["max_depth"], "max_depth")
        schemas: dict[str, Mapping[str, Shape]] = {}
        for key, spec in ingress["schemas"].items():
            compiled = _compile_schema(spec)
            if not isinstance(compiled, Mapping):
                raise TypeError("Root schemas must be objects")
            schemas[key] = compiled
        self.schemas = MappingProxyType(schemas)
        egress = config["endpoint_target"]
        profiles = {}
        for name, hosts in egress["profiles"].items():
            if type(hosts) is not list or not all(type(h) is str and _HOST.fullmatch(h) for h in hosts):
                raise ValueError("Profiles require exact lowercase ASCII domain names")
            profiles[name] = frozenset(hosts)
        self.profiles = MappingProxyType(profiles)
        self.max_response = positive_integer(egress["max_response_bytes"], "max_response_bytes")
        self.timeout = positive_integer(egress["socket_timeout_seconds"], "socket_timeout_seconds")
        self.concurrent_limit = positive_integer(egress["max_concurrent"], "max_concurrent")
        self.rate_limit = positive_integer(egress["max_requests_per_minute"], "max_requests_per_minute")
        self._lock = Lock()
        self._starts: deque[float] = deque()
        self._active = 0
        self._tls = ssl.create_default_context()

    def validate_ingress(self, raw_payload: bytes, schema_id: str) -> ValidatedDTO:
        name, _, encoding = schema_id.rpartition(".")
        if name not in self.schemas or encoding not in ("json", "form"):
            raise Rejection(400, "unknown_schema")
        if type(raw_payload) is not bytes:
            _invalid()
        if len(raw_payload) > self.max_bytes:
            raise Rejection(413, "payload_too_large")
        shape = self.schemas[name]
        try:
            text = raw_payload.decode("utf-8")
            if encoding == "json":
                _check_json_depth(text, self.max_depth)
                value = json.loads(text, object_pairs_hook=_unique_object)
            else:
                if re.search(r"%(?![a-fA-F0-9]{2})", text):
                    _invalid()
                pairs = parse_qsl(text, keep_blank_values=True, strict_parsing=True,
                                  errors="strict", max_num_fields=len(shape))
                value = _unique_object(pairs)
            return ValidatedDTO(schema_id, _fields(value, shape, encoding == "form"))
        except (ValueError, RecursionError):
            raise Rejection(400, "invalid_payload") from None

    def _admit_fetch(self) -> None:
        with self._lock:
            now = time.monotonic()
            while self._starts and self._starts[0] <= now - 60:
                self._starts.popleft()
            if self._active >= self.concurrent_limit or len(self._starts) >= self.rate_limit:
                raise Rejection(429, "egress_limit")
            self._starts.append(now)
            self._active += 1

    def safe_fetch(self, target_url: str, allowlist_profile: str) -> BrokerResponse:
        hosts = self.profiles.get(allowlist_profile, ())
        if (not hosts or type(target_url) is not str or len(target_url) > 8192
                or not target_url.isascii() or re.search(r"[\x00-\x20\x7f\\#]", target_url)):
            raise Rejection(403, "egress_denied")
        try:
            url = urlsplit(target_url)
            host = url.hostname
        except ValueError:
            raise Rejection(403, "egress_denied") from None
        if (url.scheme != "https" or host is None or host not in hosts
                or url.netloc.lower() not in (host, f"{host}:443")):
            raise Rejection(403, "egress_denied")

        self._admit_fetch()
        try:
            answers = socket.getaddrinfo(host + ".", 443, type=socket.SOCK_STREAM,
                                         proto=socket.IPPROTO_TCP)
            destinations = []
            for family, _, _, _, sockaddr in answers:
                if (family not in (socket.AF_INET, socket.AF_INET6) or sockaddr[1] != 443
                        or "%" in sockaddr[0] or not _public_address(sockaddr[0])):
                    raise Rejection(403, "egress_denied")
                address = sockaddr[0]
                if not isinstance(address, str):
                    raise Rejection(403, "egress_denied")
                destinations.append((family, (address, 443)))
            if not destinations:
                raise Rejection(502, "egress_unavailable")
            connection = _PinnedHTTPS(host, destinations[0], self.timeout, self._tls)
            try:
                path = (url.path or "/") + ("?" + url.query if url.query else "")
                connection.request("GET", path, headers={"Connection": "close", "Accept-Encoding": "identity"})
                with connection.getresponse() as response:
                    if 300 <= response.status < 400:
                        raise Rejection(403, "egress_redirect_denied")
                    transfer = response.headers.get_all("Transfer-Encoding", [])
                    lengths = response.headers.get_all("Content-Length", [])
                    if ((transfer and (len(transfer) != 1 or transfer[0].lower() != "chunked" or lengths))
                            or len(lengths) > 1 or (lengths and not re.fullmatch(r"[0-9]+", lengths[0]))):
                        raise Rejection(502, "egress_ambiguous_framing")
                    length = response.length
                    if length is not None and length > self.max_response:
                        raise Rejection(502, "egress_response_too_large")
                    body = response.read(self.max_response + 1)
                    if len(body) > self.max_response:
                        raise Rejection(502, "egress_response_too_large")
                    if length is not None and len(body) != length:
                        raise Rejection(502, "egress_incomplete_response")
                    return BrokerResponse(response.status, body)
            finally:
                connection.close()
        except (OSError, http.client.HTTPException, ValueError):
            raise Rejection(502, "egress_unavailable") from None
        finally:
            with self._lock:
                self._active -= 1


def validate_ingress(raw_payload: bytes, schema_id: str) -> ValidatedDTO:
    return current_request().boundaries.validate_ingress(raw_payload, schema_id)


def safe_fetch(target_url: str, allowlist_profile: str) -> BrokerResponse:
    return current_request().boundaries.safe_fetch(target_url, allowlist_profile)
