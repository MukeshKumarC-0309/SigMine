"""Held-out split — partition the malicious corpus into train / test by FILE.

Rules must be derived from the train files only and scored on test files they
have never seen, so the split unit is the EVTX file, never the record.

Two properties are enforced here, not left to chance:
  * Byte-identical files are grouped (by SHA-256) and always land on the same
    side. The corpus contains the same sample under two folders, so a split by
    path alone could put one copy in train and the other in test.
  * The split is stratified by tactic folder (the manifest `folder` column):
    each stratum contributes round(n * test_ratio) groups to test. A stratum
    with a single group always goes to train (it cannot be split).

Deterministic for a given (seed, test_ratio, corpus).

CLI:
    python src/split.py --seeds 0 1 2 3 4 --test-ratio 0.2 --out reports/heldout/splits
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
from typing import Any

# The corpus root folder name; a file sitting directly in it has no tactic
# folder, so when grouping duplicates prefer any member's real folder.
_ROOT_FOLDER = "EVTX-ATTACK-SAMPLES"


def norm_path(path: str) -> str:
    """Canonical repo-relative path form used as the split key."""
    return os.path.normpath(path).replace("\\", "/")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_corpus(manifest_path: str) -> list[dict[str, str]]:
    """One entry per manifest row: {path, folder, filename, sha256}."""
    files: list[dict[str, str]] = []
    with open(manifest_path, encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            path = norm_path(row["filepath"])
            files.append({
                "path": path,
                "folder": row.get("folder", ""),
                "filename": row.get("filename", os.path.basename(path)),
                "sha256": sha256_file(path),
            })
    return files


def _group_stratum(members: list[dict[str, str]]) -> str:
    folders = sorted({m["folder"] for m in members})
    real = [f for f in folders if f != _ROOT_FOLDER]
    return real[0] if real else folders[0]


def make_split(files: list[dict[str, str]], seed: int,
               test_ratio: float = 0.2) -> dict[str, Any]:
    """Stratified, duplicate-grouped file-level split. Pure function."""
    if not 0.0 < test_ratio < 1.0:
        raise ValueError(f"test_ratio must be in (0, 1), got {test_ratio}")

    groups: dict[str, list[dict[str, str]]] = {}
    for f in files:
        groups.setdefault(f["sha256"], []).append(f)

    strata: dict[str, list[str]] = {}
    for digest, members in groups.items():
        strata.setdefault(_group_stratum(members), []).append(digest)

    rng = random.Random(seed)
    test_digests: set[str] = set()
    for stratum in sorted(strata):
        digests = sorted(strata[stratum])
        rng.shuffle(digests)
        n_test = round(len(digests) * test_ratio) if len(digests) > 1 else 0
        n_test = min(n_test, len(digests) - 1)  # always keep >=1 group in train
        test_digests.update(digests[:n_test])

    def _side(is_test: bool) -> list[dict[str, str]]:
        return sorted(
            (m for d, ms in groups.items() if (d in test_digests) == is_test
             for m in ms),
            key=lambda m: m["path"],
        )

    return {
        "seed": seed,
        "test_ratio": test_ratio,
        "unit": "file (byte-identical files grouped by sha256)",
        "stratified_by": "manifest folder",
        "train": _side(False),
        "test": _side(True),
    }


def check_disjoint(split: dict[str, Any]) -> None:
    """Raise if any file (by path or by content) is on both sides."""
    train_p = {f["path"] for f in split["train"]}
    test_p = {f["path"] for f in split["test"]}
    train_h = {f["sha256"] for f in split["train"]}
    test_h = {f["sha256"] for f in split["test"]}
    if train_p & test_p:
        raise AssertionError(f"path leakage: {sorted(train_p & test_p)}")
    if train_h & test_h:
        raise AssertionError(f"content leakage: {sorted(train_h & test_h)}")


def split_path(out_dir: str, seed: int) -> str:
    return os.path.join(out_dir, f"split_seed{seed}.json")


def write_split(split: dict[str, Any], out_dir: str) -> str:
    os.makedirs(out_dir, exist_ok=True)
    path = split_path(out_dir, split["seed"])
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(split, fh, ensure_ascii=False, indent=2)
    return path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sigmine split",
        description="File-level, stratified train/test split of the malicious corpus.",
    )
    ap.add_argument("--manifest", default="manifest.csv")
    ap.add_argument("--seeds", type=int, nargs="+", default=[0, 1, 2, 3, 4])
    ap.add_argument("--test-ratio", type=float, default=0.2)
    ap.add_argument("--out", default="reports/heldout/splits")
    args = ap.parse_args(argv)

    files = load_corpus(args.manifest)
    for seed in args.seeds:
        s = make_split(files, seed, args.test_ratio)
        check_disjoint(s)
        p = write_split(s, args.out)
        print(f"seed {seed}: train {len(s['train'])}  test {len(s['test'])}  -> {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
