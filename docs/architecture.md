# Protective architecture and measurement contract

## Request and state boundaries

The route determines the capability and schema. Authentication resolves tenant and subject from the server session. Access checks precede payload reads. The gate accepts exact object keys and typed values. The form parser decodes form encoding once. JSON strings remain application data. Structural depth starts at one for the root container. The byte cap applies before parsing.

Entity reads and writes include the tenant in the lookup. A write transaction covers the version comparison, state transition, and principal-scoped receipt. A fresh key is admitted only while its tenant has room under the configured receipt cap. Existing keys retain their replay semantics. These guarantees assume the workers share the same local SQLite file.

The egress broker admits an allowlisted HTTPS origin under a per-instance request and concurrency budget. It validates the full address set before connecting. It checks TLS against the approved hostname and rejects ambiguous response framing. The benchmark listener uses loopback. The schema benchmark runs in process.

## Benchmark specification

Each seed produces 1,200 valid nested objects and 1,200 invalid variants. Valid labels include ordinary text, quotation marks, Unicode, and bracket literals. Each invalid case has a missing required field, an extra field, or a value of the wrong type. A seeded generator varies the values and shuffles the cases. A positive label means schema-invalid. The expected decision comes from fixture construction.

| Report field | Definition |
|---|---|
| tp / fn | Invalid cases rejected / accepted |
| fp / tn | Valid cases rejected / accepted |
| f1 | 2 × TP / (2 × TP + FP + FN) |
| fpr | FP / (FP + TN) |
| cases | TP + FP + TN + FN for one corpus pass |
| p99_ms_by_pass | Five nearest-rank P99 values in milliseconds. Each uses the observation at one-based rank ceil(0.99 × cases) in ascending service-time order. |
| median_p99_ms | Median of the five per-pass P99 values |

The harness warms up with 64 cases. Four worker threads then validate disjoint parts of the same corpus in each pass. Timing starts immediately before validation and ends after the result or rejection is classified. Fixture construction, pool queueing, HTTP transport, and SQLite are outside the timed interval. Counts must agree between repetitions. Wall-clock samples can vary with scheduling.

## Measurement provenance

The initial repository at commit `0f49c5e` contained 22 passing tests and no saved benchmark report. The baseline files were measured retrospectively by running the new harness against the archived implementation. The final reports use the installed CLI. Both sets used Python 3.12.14, the same machine, and the same inputs. Each seed's baseline run immediately preceded its final run.

| Seed | Baseline ingress P99 (ms) | Final ingress P99 (ms) | Baseline FP / FN | Final FP / FN |
|---:|---:|---:|---:|---:|
| 42 | 0.1295 | 0.0628 | 0 / 0 | 0 / 0 |
| 108 | 0.1527 | 0.0634 | 0 / 0 | 0 / 0 |
| 2026 | 0.1602 | 0.0618 | 0 / 0 | 0 / 0 |

The baseline static checks reported 199 strict mypy diagnostics and 11 Ruff diagnostics across the original source and tests. The baseline mypy invocation used explicit package bases for its namespace-package layout. Final checks include the benchmark and its tests.

These measurements establish conformance to the configured schema on this corpus. Vulnerability-detection accuracy and detection latency remain unmeasured. The repository has no statistical vulnerability detector, AST mutator, or async crawler. Statistical detector calibration would require a detector and independently labeled observations.
