import unittest
from unittest.mock import patch

from src.benchmark import Case, corpus, measure


class BenchmarkTests(unittest.TestCase):
    def test_seed_reproduces_labels_and_samples(self) -> None:
        cases = corpus(42)
        self.assertEqual(cases, corpus(42))
        self.assertNotEqual(cases, corpus(108))
        self.assertEqual(sum(case.invalid for case in cases), len(cases) // 2)

    def test_metric_counts_include_both_kinds_of_error(self) -> None:
        accepted = b'{"samples":[]}'
        rejected = b'{}'
        cases = [Case(accepted, False), Case(rejected, True), Case(rejected, False), Case(accepted, True)]
        with patch("src.benchmark.corpus", return_value=cases):
            report = measure(42)
        self.assertEqual((report.tp, report.fp, report.tn, report.fn), (1, 1, 1, 1))
        self.assertEqual((report.f1, report.fpr), (0.5, 0.5))
