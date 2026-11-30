"""Offline conformance and service-time benchmark for the ingress schema gate."""

import argparse
import json
import math
import random
import statistics
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from time import perf_counter_ns

from src.architecture.boundary_controls import BoundaryControls
from src.runtime import Rejection, read_policy


@dataclass(frozen=True)
class Case:
    body: bytes
    invalid: bool


def corpus(seed: int) -> list[Case]:
    rng = random.Random(seed)
    cases = []
    for i in range(1200):
        text = rng.choice(("ordinary text ", 'quoted "word" ', "café ", "[brackets] ")) * rng.randint(1, 96)
        valid = {"samples": [{"label": text, "active": bool(i % 2)}]}
        cases.append(Case(json.dumps(valid).encode(), False))
        row: dict[str, object] = dict(valid["samples"][0])
        match i % 3:
            case 0:
                del row["label"]
            case 1:
                row["extra"] = i
            case _:
                row["active"] = str(row["active"])
        cases.append(Case(json.dumps({"samples": [row]}).encode(), True))
    rng.shuffle(cases)
    return cases


@dataclass(frozen=True)
class Report:
    benchmark: str
    seed: int
    cases: int
    tp: int
    fp: int
    tn: int
    fn: int
    f1: float
    fpr: float
    workers: int
    p99_ms_by_pass: list[float]
    median_p99_ms: float


def measure(seed: int) -> Report:
    config = read_policy()["boundary_controls"]
    config["nested_payload"]["schemas"]["sample"] = {"samples": [{"label": "string", "active": "boolean"}]}
    gate = BoundaryControls(config)
    cases = corpus(seed)

    def batch(part: list[Case]) -> list[tuple[bool, bool, int]]:
        samples = []
        for case in part:
            start = perf_counter_ns()
            try:
                gate.validate_ingress(case.body, "sample.json")
                rejected = False
            except Rejection as error:
                if error.code != "invalid_payload":
                    raise
                rejected = True
            samples.append((case.invalid, rejected, perf_counter_ns() - start))
        return samples

    workers = 4
    parts = [cases[k::workers] for k in range(workers)]
    batch(cases[:64])
    percentiles = []
    tp = fp = tn = fn = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for run in range(5):
            observations = [item for group in pool.map(batch, parts) for item in group]
            durations = sorted(duration for _, _, duration in observations)
            percentiles.append(durations[math.ceil(0.99 * len(durations)) - 1] / 1e6)
            counts = [sum((want, got) == pair for want, got, _ in observations)
                      for pair in ((True, True), (False, True), (False, False), (True, False))]
            if run and counts != [tp, fp, tn, fn]:
                raise RuntimeError("Schema decisions varied between repetitions")
            tp, fp, tn, fn = counts
    return Report("ingress_schema_conformance", seed, len(cases), tp, fp, tn, fn,
                  2 * tp / (2 * tp + fp + fn), fp / (fp + tn), workers, percentiles,
                  statistics.median(percentiles))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = measure(args.seed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8")
    return int(bool(report.fn or report.fp))


if __name__ == "__main__":
    sys.exit(main())
