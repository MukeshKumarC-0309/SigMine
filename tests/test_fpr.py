"""FPR reporting tests: no baseline-derived FPR number may leak into outputs.

Run:  python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import validate  # noqa: E402

RULES = [
    {"rule_id": "r1", "sample": "a.evtx", "tactic": "Execution", "out": "rules/a.yml"},
    {"rule_id": "r2", "sample": "b.evtx", "tactic": "Execution", "out": "rules/b.yml"},
]
MAL = {"r1": {"files": {"a.evtx"}, "events": 3}}  # r2 misses its own sample


def _fpr(per_rule_hits: dict[str, int], total: int) -> dict:
    per = {rid: {"event_keys": {("x.evtx", i) for i in range(n)}}
           for rid, n in per_rule_hits.items()}
    return {"source": "indep", "files": 1, "eid1_total": total, "per_rule": per,
            "ruleset_FPR": 0.0}


class NotMeasuredTest(unittest.TestCase):
    def setUp(self):
        self.rows = validate.build_scorecard(RULES, MAL, None)
        self.agg = validate._aggregate(self.rows, None)

    def test_no_fpr_number_anywhere(self):
        for r in self.rows:
            self.assertEqual(r["FPR"], validate.FPR_NOT_MEASURED)
            self.assertFalse(r["fpr_measured"])
            self.assertIsNone(r["benign_events_matched"])
        self.assertEqual(self.agg["mean_FPR_overall"], validate.FPR_NOT_MEASURED)
        self.assertEqual(self.agg["ruleset_FPR"], validate.FPR_NOT_MEASURED)
        for d in self.agg["by_tactic"].values():
            self.assertEqual(d["mean_FPR"], validate.FPR_NOT_MEASURED)

    def test_no_discard_without_measurement(self):
        self.assertEqual([r["verdict"] for r in self.rows], ["accept", "flag"])
        self.assertEqual(self.agg["discarded"], 0)


class MeasuredTest(unittest.TestCase):
    def test_threshold_discards(self):
        rows = validate.build_scorecard(RULES, MAL, _fpr({"r1": 10}, 100))
        self.assertEqual(rows[0]["FPR"], 0.10)
        self.assertEqual(rows[0]["verdict"], "discard")
        self.assertEqual(rows[1]["FPR"], 0.0)
        self.assertEqual(rows[1]["verdict"], "flag")

    def test_below_threshold_accepts(self):
        rows = validate.build_scorecard(RULES, MAL, _fpr({"r1": 4}, 100))
        self.assertEqual(rows[0]["verdict"], "accept")


class IndexTest(unittest.TestCase):
    def test_same_event_counted_once(self):
        det = [{"id": "r1", "count": 2, "matches": [
            {"OriginalLogfile": "x.evtx", "EventRecordID": 7, "row_id": 1},
            {"OriginalLogfile": "x.evtx", "EventRecordID": 7, "row_id": 2}]}]
        self.assertEqual(len(validate.index_detections(det)["r1"]["event_keys"]), 1)


class IndependenceTest(unittest.TestCase):
    """An 'independent' benign set must share no file content with excluded data."""

    def test_refuses_copy_of_baseline_even_if_renamed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "baseline.evtx")
            indep = os.path.join(tmp, "indep")
            os.makedirs(indep)
            with open(base, "wb") as fh:
                fh.write(b"same-bytes")
            with open(os.path.join(indep, "renamed.evtx"), "wb") as fh:
                fh.write(b"same-bytes")
            with self.assertRaises(SystemExit):
                validate.check_independent(indep, [base])

    def test_accepts_distinct_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "baseline.evtx")
            indep = os.path.join(tmp, "indep")
            os.makedirs(indep)
            with open(base, "wb") as fh:
                fh.write(b"one")
            with open(os.path.join(indep, "other.evtx"), "wb") as fh:
                fh.write(b"two")
            self.assertEqual(len(validate.check_independent(indep, [base])), 1)

    def test_refuses_empty_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                validate.check_independent(tmp, [])


if __name__ == "__main__":
    unittest.main()
