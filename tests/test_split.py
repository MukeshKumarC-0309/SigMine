"""Leakage tests for the held-out split: no file may be on both sides.

Run:  python -m unittest discover -s tests -v
The corpus-dependent tests skip when data/ or parsed/ is absent (they are not
redistributed); the synthetic and committed-split tests always run.
"""

from __future__ import annotations

import glob
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

import split as splitmod  # noqa: E402

SEEDS = range(5)


def _f(path: str, folder: str, digest: str) -> dict[str, str]:
    return {"path": path, "folder": folder,
            "filename": os.path.basename(path), "sha256": digest}


def _synthetic() -> list[dict[str, str]]:
    files = [_f(f"data/m/Exec/e{i}.evtx", "Execution", f"e{i}") for i in range(20)]
    files += [_f(f"data/m/Disc/d{i}.evtx", "Discovery", f"d{i}") for i in range(6)]
    files.append(_f("data/m/Solo/s.evtx", "Solo", "s"))
    # byte-identical copy filed under two folders (as UACME_59 is in the corpus)
    files.append(_f("data/m/Exec/dup.evtx", "Execution", "DUP"))
    files.append(_f("data/m/dup.evtx", "EVTX-ATTACK-SAMPLES", "DUP"))
    return files


def assert_no_leak(tc: unittest.TestCase, s: dict) -> None:
    train_p = {f["path"] for f in s["train"]}
    test_p = {f["path"] for f in s["test"]}
    tc.assertEqual(train_p & test_p, set(), "file path in both train and test")
    train_h = {f["sha256"] for f in s["train"]}
    test_h = {f["sha256"] for f in s["test"]}
    tc.assertEqual(train_h & test_h, set(), "file content in both train and test")


class SyntheticSplitTest(unittest.TestCase):
    def test_disjoint_and_complete(self):
        files = _synthetic()
        for seed in SEEDS:
            s = splitmod.make_split(files, seed, 0.2)
            assert_no_leak(self, s)
            splitmod.check_disjoint(s)
            self.assertEqual({f["path"] for f in s["train"] + s["test"]},
                             {f["path"] for f in files})

    def test_identical_copies_stay_together(self):
        for seed in range(50):
            s = splitmod.make_split(_synthetic(), seed, 0.2)
            sides = {("test" if f in s["test"] else "train")
                     for f in s["train"] + s["test"] if f["sha256"] == "DUP"}
            self.assertEqual(len(sides), 1)

    def test_singleton_stratum_goes_to_train(self):
        s = splitmod.make_split(_synthetic(), 0, 0.5)
        self.assertIn("data/m/Solo/s.evtx", {f["path"] for f in s["train"]})

    def test_seed_is_deterministic_and_matters(self):
        a = splitmod.make_split(_synthetic(), 3, 0.2)
        b = splitmod.make_split(_synthetic(), 3, 0.2)
        c = splitmod.make_split(_synthetic(), 4, 0.2)
        self.assertEqual(a, b)
        self.assertNotEqual(a["test"], c["test"])

    def test_check_disjoint_catches_leak(self):
        s = splitmod.make_split(_synthetic(), 0, 0.2)
        s["test"].append(s["train"][0])
        with self.assertRaises(AssertionError):
            splitmod.check_disjoint(s)


class CommittedSplitsTest(unittest.TestCase):
    """The split files the published numbers came from."""

    def test_committed_splits_disjoint(self):
        paths = glob.glob(os.path.join(ROOT, "reports", "heldout", "splits", "*.json"))
        if not paths:
            self.skipTest("no committed splits")
        for p in paths:
            with open(p, encoding="utf-8") as fh:
                s = json.load(fh)
            with self.subTest(split=os.path.basename(p)):
                assert_no_leak(self, s)


class RealCorpusSplitTest(unittest.TestCase):
    """Against the real corpus, when it is present locally."""

    @classmethod
    def setUpClass(cls):
        os.chdir(ROOT)
        if not os.path.isdir("data/malicious"):
            raise unittest.SkipTest("malicious corpus not present")
        cls.files = splitmod.load_corpus("manifest.csv")

    def test_real_splits_disjoint(self):
        for seed in SEEDS:
            with self.subTest(seed=seed):
                assert_no_leak(self, splitmod.make_split(self.files, seed, 0.2))

    def test_extraction_input_excludes_test_files(self):
        """The parsed files Phase 2 reads for a split never include a test file."""
        import tempfile
        import extract_signals
        if not os.path.exists("parsed/malicious/parse_summary.json"):
            self.skipTest("parsed corpus not present")
        with open("parsed/malicious/parse_summary.json", encoding="utf-8") as fh:
            parsed = {splitmod.norm_path(f["path"]): os.path.basename(f["out"])
                      for f in json.load(fh)["files"]}
        for seed in SEEDS:
            s = splitmod.make_split(self.files, seed, 0.2)
            with tempfile.TemporaryDirectory() as tmp:
                p = splitmod.write_split(s, tmp)
                train_names = extract_signals.train_parsed_names(p, "parsed/malicious")
            test_names = {parsed[f["path"]] for f in s["test"]}
            with self.subTest(seed=seed):
                self.assertEqual(train_names & test_names, set())
                self.assertEqual(len(train_names), len(s["train"]))


if __name__ == "__main__":
    unittest.main()
