# Aegis-Spec

[![Checks](https://github.com/marciabanda208-cloud/aegis-spec/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/marciabanda208-cloud/aegis-spec/actions/workflows/checks.yml)

[简体中文](README.zh-CN.md) · [Architecture](docs/architecture.md) · [Integration guide](docs/integration.md) · [MIT license](LICENSE)

A small Python reference implementation for multi-tenant web services. Follow a request from its bearer token to a tenant-owned SQLite row, then see what happens when two clients try to advance that row at the same version.

**Python 3.12+ · Standard-library runtime · Offline benchmark**

## Try it locally

From the repository root, run the tests and generate your own ingress report. The test suite creates temporary databases. The benchmark needs no accounts, credentials, or external targets.

```sh
python -m unittest discover -v
python -m pip install -e .
aegis-bench --seed 42 --output local-report.json
```

The report contains the confusion matrix and five P99 samples. Exit code `0` means every decision agreed with its fixture label.

## What the code enforces

| When | Guarantee | Implementation |
|---|---|---|
| A request arrives | Its session binds a subject, tenant, and capabilities. The route checks its capability before reading the body. | [Access middleware](src/security/aegis_guard.py) |
| A handler reads input or calls an upstream | JSON and form fields must match their schema. Outbound HTTPS uses explicit hostname profiles, checks every DNS answer, and connects to a vetted address. | [Boundary controls](src/architecture/boundary_controls.py) |
| Clients race or retry | A tenant-scoped version check, state change, and idempotency receipt commit in one transaction. Replaying the same key returns the recorded outcome. | [State engine](src/architecture/state_guard.py) |

For a concrete example, an entity starts at `PENDING`, version `0`. Two clients submit `VERIFIED` with version `0` and different keys. One advances the entity to version `1` and the other receives HTTP 409. Retry the winning key and the server returns the original success. [Read the concurrency test](tests/test_application.py).

## What the benchmark measures

Each seed generates 1,200 valid and 1,200 invalid nested JSON fixtures. Across seeds 42, 108, and 2026, the ingress gate matched every expected decision. For seed 42, the median of five P99 validation times fell from **0.1295 ms to 0.0628 ms** on the recorded machine. HTTP, storage, queueing, and vulnerability detection are outside this measurement. [Method and baseline](docs/architecture.md) · [Recorded result](artifacts/benchmark_report.json)

## Using the reference

The benchmark HTTP server binds to loopback. Outbound profiles start empty. State and session sharing require a common local SQLite file, and each application instance has its own egress budget. The integration guide covers policy configuration, request formats, session provisioning, and retry behavior. [Integration guide](docs/integration.md) · [Default policy](src/aegis_policy.json)

Contributions are welcome. For a boundary or concurrency change, include a regression test that shows the expected behavior. For a performance change, include the seed, Python version, and both measurement runs.
