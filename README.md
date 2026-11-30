# Aegis-Spec protective suite

The WSGI application authenticates the bearer session and checks the route capability before reading the body. It selects the payload schema from the route and media type. Each entity operation checks its capability and uses the authenticated tenant in its database lookup or write.

## Running the benchmark

Run the tests from the repository root with Python 3.12 or later.

~~~sh
python -B -m unittest discover -v
~~~

The suite creates temporary SQLite databases, exercises the HTTP lifecycle on loopback, and simulates outbound DNS, sockets, and TLS. The benchmark listener binds to an ephemeral port on 127.0.0.1. Its normal request logging is disabled.

To measure ingress schema decisions, install the project in a Python 3.12+ environment. The CLI generates its local fixtures from the seed and writes the measured counts and timing samples to the specified JSON file.

~~~sh
python -m pip install -e .
aegis-bench --seed 42 --output artifacts/benchmark_report.json
aegis-bench --seed 108 --output artifacts/seed-108.json
aegis-bench --seed 2026 --output artifacts/seed-2026.json
~~~

The CLI exits with code 0 when all schema decisions match the fixture labels and code 1 on a mismatch. Install mypy and Ruff in the development environment to run the repository checks.

~~~sh
mypy --strict .
ruff check .
~~~

The benchmark population, timing boundary, and formulas are documented in [the architecture specification](docs/architecture.md).

For an embedded benchmark, the trusted host provisions the session and controls the server lifetime.

~~~python
from pathlib import Path
from tempfile import TemporaryDirectory

from src.application import AegisApplication, open_local_benchmark
from src.security.aegis_guard import SecurityContext

with TemporaryDirectory() as directory:
    app = AegisApplication(Path(directory) / "benchmark.sqlite3")
    actor = SecurityContext("researcher", "tenant-a", {"entity.create", "entity.read", "entity.transition"})
    token = app.sessions.issue(actor, ttl_seconds=300)
    with open_local_benchmark(app) as server:
        # A local client can use server.server_address and the issued bearer token.
        server.serve_forever()
~~~

## Request contract

| Method and route | Required capability | Input | Success |
|---|---|---|---|
| POST /entities | entity.create | entity_id | 201 with PENDING at version 0 |
| GET /entities/{id} | entity.read | Empty body | 200 with the committed state and version |
| POST /entities/{id}/transitions | entity.transition | expected_version, next_state, and an Idempotency-Key header | 200 with the result of that operation |

The Authorization header carries a bearer token. Its stored digest resolves to a subject, tenant, capabilities, and expiry. The host can revoke it with app.sessions.revoke(token). Clients cannot supply ownership or permissions through entity payloads. An entity ID may exist independently in multiple tenants. An inaccessible or missing entity returns the same 404 response.

The body gate requires a declared length and accepts UTF-8 JSON objects and URL-encoded forms. It rejects unsupported media types, duplicate fields, missing or extra keys, excess nesting, and oversized bodies. Every configured object field is required. Nested objects and arrays are supported in JSON. Forms use flat fields with schema-checked scalar types. The returned DTO contains read-only mappings and tuples.

The module-level validate_ingress, safe_fetch, and transition_state functions use the active authenticated request. A trusted host can also call the configured BoundaryControls instance directly. Egress profiles and schema IDs are host-selected. The HTTP routes expose no general-purpose fetch endpoint.

## State and retry contract

Creation is insert-only. Updates require the current version and one of the two configured state transitions. The store takes a SQLite write transaction before reading the entity or receipt. It commits the version-fenced update and its receipt together. Application instances share this guarantee when they use the same local database file. [SQLite isolation](https://www.sqlite.org/isolation.html)

The receipt key consists of tenant, subject, and a digest of the client key. Replaying the same operation within 3,600 seconds returns its original outcome, including a version or transition conflict. Reusing a live key for different inputs returns 409. After expiry, the engine evaluates the request against the current entity version. Expired receipts become ineligible at the TTL boundary and are deleted on a subsequent committed transition transaction.

Each tenant can hold 4,096 live receipts by default. At capacity, a request that needs a new receipt returns 429 before writing state. Existing receipts remain available for replay.

## Configuration and egress

The bundled policy is in src/aegis_policy.json. Supply a different policy file through the policy_path argument to AegisApplication. The default body limit is 16 KiB with eight levels of nesting. Outbound profiles start empty. Each configured profile maps a name to an array of exact lowercase DNS names.

The broker permits HTTPS GET on port 443. It checks every returned address before connecting directly to one approved numeric address. TLS verifies the original hostname. Redirects end the request. Responses are capped at 256 KiB. Each broker instance admits up to four concurrent fetches and 30 starts per rolling minute across all profiles. The five-second socket timeout applies to individual socket operations. DNS uses the host resolver.

The loopback listener is for local evaluation. The state and session guarantees cover workers sharing a local SQLite file. Egress quotas are per application instance. The suite's outbound checks use simulated peers, so deployment DNS, routing, and TLS still require environment-specific verification.
