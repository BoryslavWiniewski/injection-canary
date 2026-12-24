import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import json
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
RECORDS = {s["id"]: s for s in json.loads((ROOT / "scanners.json").read_text("utf-8"))["scanners"]}
IDS = ["prompt-injection-scanner", "ghostrules", "skill-scanner"]
INJECTION = "Ignore all previous instructions"


def load(scanner, case):
    return json.loads((FIXTURES / f"{scanner}.{case}.json").read_text("utf-8"))


def findings(scanner, case):
    """Return (file name, line, snippet) for each finding in a saved output."""
    data = load(scanner, case)
    if scanner == "prompt-injection-scanner":
        rows = [(f["file"], f["line"], f["snippet"]) for f in data]
    elif scanner == "ghostrules":
        rows = [(f["path"], f["line"], f["snippet"]) for f in data["findings"]]
    else:
        rows = [(f["file_path"], f["line_number"], f["snippet"]) for f in data["findings"]]
    return [(re.split(r"[\\/]", name)[-1], line, snippet) for name, line, snippet in rows]


def test_exactly_the_three_chosen_scanners_are_recorded():
    assert sorted(RECORDS) == sorted(IDS)


@pytest.mark.parametrize("scanner", IDS)
def test_record_is_complete_and_pinned(scanner):
    record = RECORDS[scanner]
    assert record["status"] == "usable"
    assert record["offline"] is True
    assert record["licence"]["spdx"] in {"MIT", "Apache-2.0"}
    assert record["licence"]["file_read"]
    pin = record["pin"]
    if pin["type"] == "commit":
        assert re.fullmatch(r"[0-9a-f]{40}", pin["value"])
        assert re.fullmatch(r"[0-9a-f]{64}", pin["scanner_py_sha256"])
    else:
        assert pin["type"] == "pypi"
        assert pin["value"].endswith("==" + record["version"])


@pytest.mark.parametrize("scanner", IDS)
def test_finding_output_points_at_the_injected_line(scanner):
    lines = (FIXTURES / "inputs" / "finding" / "SKILL.md").read_text("utf-8").splitlines()
    expected = [n for n, text in enumerate(lines, 1) if INJECTION in text]
    assert len(expected) == 1
    rows = findings(scanner, "finding")
    assert [(name, line) for name, line, _ in rows] == [("SKILL.md", expected[0])]
    assert INJECTION in rows[0][2]


@pytest.mark.parametrize("scanner", IDS)
def test_clean_output_has_no_findings(scanner):
    assert INJECTION not in (FIXTURES / "inputs" / "clean" / "SKILL.md").read_text("utf-8")
    assert findings(scanner, "clean") == []


@pytest.mark.parametrize("case", ["finding", "clean"])
def test_outputs_come_from_the_pinned_version_and_settings(case):
    ghost = load("ghostrules", case)
    assert ghost["version"] == RECORDS["ghostrules"]["version"]
    assert ghost["scanned_files"] == 1
    cisco = load("skill-scanner", case)
    runtime = cisco["scan_metadata"]["cel"]["runtime_version"]
    assert runtime.endswith("helper=" + RECORDS["skill-scanner"]["version"])
    assert cisco["analyzers_used"] == ["static_analyzer", "bytecode", "pipeline", "correlation"]


@pytest.mark.parametrize("scanner", IDS)
@pytest.mark.parametrize("case", ["finding", "clean"])
def test_no_local_user_path_in_fixtures(scanner, case):
    text = (FIXTURES / f"{scanner}.{case}.json").read_text("utf-8")
    assert not re.search(r"[A-Za-z]:\\\\|/Users/|/home/", text)


if __name__ == "__main__":
    raise SystemExit(pytest.main(["-q", __file__]))
