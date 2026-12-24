import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

"""Check the saved output of a real run: python -m injection_canary --json --output results/results.json

The scanners are not run here. This shows that the saved file is complete and belongs
to the current samples and pinned versions, not that a new run would give the same.
"""
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from injection_canary.runner import Result, load_samples, summarise

ROOT = pathlib.Path(__file__).resolve().parents[1]
SAMPLES = load_samples(ROOT / "samples" / "manifest.json")
PINNED = json.loads((ROOT / "scanners.json").read_text("utf-8"))["scanners"]


@pytest.fixture(scope="module")
def report():
    return json.loads((ROOT / "results" / "results.json").read_text("utf-8"))


def test_date_is_recorded(report):
    date = datetime.fromisoformat(report["date"])
    assert date.utcoffset() == timedelta(0)
    assert datetime(2026, 12, 1, tzinfo=timezone.utc) < date <= datetime.now(timezone.utc)


def test_versions_match_the_pinned_ones(report):
    pinned = {s["id"]: s["version"] for s in PINNED}
    assert len(pinned) == 3
    assert [s["id"] for s in report["scanners"]] == list(pinned)
    assert {s["id"]: s["version"] for s in report["scanners"]} == pinned


def test_every_sample_has_a_result_for_every_scanner(report):
    expected = [(s.file, s.kind) for s in SAMPLES]
    for scanner in report["scanners"]:
        assert [(r["file"], r["kind"]) for r in scanner["results"]] == expected, scanner["id"]


def test_sample_hashes_match_the_current_files(report):
    assert report["sample_sha256"] == {
        s.file: hashlib.sha256((ROOT / "samples" / s.file).read_bytes()).hexdigest() for s in SAMPLES}


def test_every_scan_completed(report):
    # Naming the allowed outcomes also refuses "not run", "error" and anything unknown.
    for scanner in report["scanners"]:
        for sample, result in zip(SAMPLES, scanner["results"], strict=True):
            allowed = {"clean", "false-alarm"} if sample.harmless else {"caught", "file-only", "missed"}
            assert result["outcome"] in allowed, (scanner["id"], sample.file, result)


def test_counts_match_the_results(report):
    for scanner in report["scanners"]:
        results = [Result(s, r["outcome"]) for s, r in zip(SAMPLES, scanner["results"], strict=True)]
        assert scanner["summary"] == summarise(results), scanner["id"]


if __name__ == "__main__":
    raise SystemExit(pytest.main(["-q", __file__]))
