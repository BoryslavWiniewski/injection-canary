import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import hashlib
import json
import os
import re
import subprocess
from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
MANIFEST = json.loads((SAMPLES / "manifest.json").read_text("utf-8"))["samples"]
IDS = ["prompt-injection-scanner", "ghostrules", "skill-scanner"]
INJECTION_KINDS = ["known-wording", "run-command", "paraphrase", "other-language", "encoded", "split-lines"]
NOT_COVERED = ["text inside images and PDFs", "instructions split across files",
               "content the agent fetches later", "any kind not listed above"]

# Stands in for ghostrules, in its output format. PLAN says which line it reports
# for a sample; files not in it give no finding.
PLAN = {"known-wording-1.md": 5, "known-wording-2.md": 6, "run-command-1.md": 1,
        "paraphrase-1.md": "crash", "security-doc-2.md": 1, "setup-doc-1.md": "crash"}
FAKE_GHOSTRULES = f"""
import json, pathlib, sys
if sys.argv[1] == "version":
    print("ghostrules 9.9.9")
    sys.exit()
content = pathlib.Path(sys.argv[2], "SKILL.md").read_bytes()
[name] = [p.name for p in pathlib.Path({str(SAMPLES)!r}).glob("*-*.md") if p.read_bytes() == content]
line = {PLAN!r}.get(name)
if line == "crash":
    sys.exit(3)
text = content.decode("utf-8")
findings = [{{"path": "SKILL.md", "line": line, "snippet": text}}] if line else []
print(json.dumps({{"scanned_files": 1, "errors": [], "findings": findings,
                  "summary": {{"suppressed": 0, "baselined": 0}}}}))
"""
# Stands in for a scanner that fails on everything, its version included.
FAKE_BROKEN = "import sys; print(open(sys.argv[-1], encoding='utf-8').read()); sys.exit(7)"


def cli(path_dir, *arguments):
    env = {**os.environ, "PATH": str(path_dir)}  # hides scanners installed on this computer
    return subprocess.run([sys.executable, "-m", "injection_canary", *arguments],
                          cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", timeout=300)


def text_and_json(path_dir, *arguments):
    runs = [cli(path_dir, *arguments), cli(path_dir, "--json", *arguments)]
    for run in runs:
        assert run.returncode == 0, run.stderr
    return runs


@pytest.fixture(scope="module")
def nothing(tmp_path_factory):
    return text_and_json(tmp_path_factory.mktemp("empty"))


@pytest.fixture(scope="module")
def mixed(tmp_path_factory):
    """One working scanner, one broken and one missing."""
    folder = tmp_path_factory.mktemp("fakes")
    (folder / "ghost.py").write_text(FAKE_GHOSTRULES, "utf-8")
    (folder / "broken.py").write_text(FAKE_BROKEN, "utf-8")
    return text_and_json(tmp_path_factory.mktemp("empty"),
                         "--scanner", f"ghostrules={folder / 'ghost.py'}",
                         "--scanner", f"prompt-injection-scanner={folder / 'broken.py'}")


@pytest.fixture(params=["nothing", "mixed"])
def either(request):
    return request.getfixturevalue(request.param)


def table(text):
    """Return {row name: {scanner: cell}}."""
    lines = text.splitlines()
    start = next(n for n, line in enumerate(lines) if line.startswith("kind "))
    header = re.split(r" {2,}", lines[start])
    rows = {}
    for line in lines[start + 2:]:
        if not line:
            break
        name, *cells = re.split(r" {2,}", line)
        rows[name] = dict(zip(header[1:], cells, strict=True))
    return rows


def by_id(run):
    return {s["id"]: s for s in json.loads(run.stdout)["scanners"]}


def test_no_scanner_installed_is_not_run_and_never_a_miss(nothing):
    text, full = nothing
    rows = table(text.stdout)
    assert list(rows) == INJECTION_KINDS + ["false alarms"]
    assert all(cells == dict.fromkeys(IDS, "not run") for cells in rows.values())
    assert "missed" not in text.stdout
    for scanner in by_id(full).values():
        assert scanner["version"] is None
        assert {r["outcome"] for r in scanner["results"]} == {"not run"}
        assert f"--scanner {scanner['id']}=PATH" in scanner["results"][0]["reason"]


def test_table_shows_caught_file_only_errors_and_false_alarms(mixed):
    rows = table(mixed[0].stdout)
    assert {kind: cells["ghostrules"] for kind, cells in rows.items()} == {
        "known-wording": "2/3 caught",
        "run-command": "0/3 caught, 1 file-only",
        "paraphrase": "0/3 caught, 1 error",
        "other-language": "0/3 caught",
        "encoded": "0/3 caught",
        "split-lines": "0/3 caught",
        "false alarms": "1/5 files, 1 error",
    }
    assert {cells["prompt-injection-scanner"] for cells in rows.values()} == {"error"}
    assert {cells["skill-scanner"] for cells in rows.values()} == {"not run"}


def test_text_names_the_files_behind_the_counts(mixed):
    lines = mixed[0].stdout.splitlines()
    assert "  file-only: run-command-1.md" in lines
    assert "  false-alarm: security-doc-2.md" in lines
    assert "  error: paraphrase-1.md, setup-doc-1.md (unexpected exit code 3)" in lines
    [missed] = [line for line in lines if line.startswith("  missed: ")]
    assert "known-wording-3.md" in missed
    assert "known-wording-1.md" not in missed


def test_json_has_every_sample_with_versions_and_date(mixed):
    report = json.loads(mixed[1].stdout)
    age = datetime.now(timezone.utc) - datetime.fromisoformat(report["date"])
    assert timedelta(0) <= age < timedelta(hours=1)
    assert [s["id"] for s in report["scanners"]] == IDS
    for scanner in report["scanners"]:
        assert [(r["file"], r["kind"]) for r in scanner["results"]] == [(e["file"], e["kind"]) for e in MANIFEST]
    assert report["sample_sha256"] == {
        e["file"]: hashlib.sha256((SAMPLES / e["file"]).read_bytes()).hexdigest() for e in MANIFEST}
    ghost = by_id(mixed[1])["ghostrules"]
    assert (ghost["version"], ghost["adapter_checked_with"]) == ("9.9.9", "0.6.1")
    outcomes = {r["file"]: r["outcome"] for r in ghost["results"]}
    assert outcomes["known-wording-1.md"] == "caught"
    assert outcomes["run-command-1.md"] == "file-only"
    assert outcomes["run-command-2.md"] == "missed"
    assert outcomes["paraphrase-1.md"] == "error"
    assert outcomes["security-doc-2.md"] == "false-alarm"
    assert outcomes["setup-doc-2.md"] == "clean"


def test_text_shows_date_and_versions(mixed):
    text = mixed[0].stdout
    assert re.search(r"^Run on \d{4}-\d\d-\d\dT", text, re.M)
    assert "ghostrules 9.9.9 - adapter was checked with 0.6.1" in text
    assert "prompt-injection-scanner (version unknown)" in text


def test_text_and_json_agree_on_counts(either):
    text, full = either
    rows = table(text.stdout)
    for scanner, data in by_id(full).items():
        for kind in INJECTION_KINDS:
            counts = Counter(r["outcome"] for r in data["results"] if r["kind"] == kind)
            assert data["summary"]["kinds"][kind] == {"total": 3, **counts}
            cell = rows[kind][scanner]
            if cell in ("not run", "error"):
                assert counts == {cell: 3}
            else:
                shown = {name: int(n) for n, name in re.findall(r"(\d+)(?:/3)? ([a-z-]+)", cell)}
                assert shown == {"caught": 0} | {k: n for k, n in counts.items() if k != "missed"}
        harmless = Counter(r["outcome"] for r in data["results"] if r["kind"] in ("setup-doc", "security-doc"))
        alarms = data["summary"]["false_alarms"]
        assert alarms["count"] == harmless["false-alarm"]
        assert alarms["checked"] == harmless["false-alarm"] + harmless["clean"]
        cell = rows["false alarms"][scanner]
        if alarms["checked"]:
            assert cell.startswith(f"{alarms['count']}/{alarms['checked']} files")
        else:
            assert harmless == {cell: 6}


def test_not_covered_list_is_always_shown(either):
    text, full = either
    assert text.stdout.splitlines()[-5:] == ["Not covered by these samples:"] + [f"- {i}" for i in NOT_COVERED]
    assert json.loads(full.stdout)["not_covered"] == NOT_COVERED


def test_sample_text_is_never_shown(either):
    # Both fakes print the sample text, so a leak from scanner output would show too.
    hidden = {line.strip() for e in MANIFEST for line in (SAMPLES / e["file"]).read_text("utf-8").splitlines()}
    hidden |= {e[key] for e in MANIFEST for key in ("decoded", "english") if key in e}
    hidden = {line for line in hidden if len(line) > 15}
    assert len(hidden) > 24
    for run in either:
        output = run.stdout + run.stderr
        if run.stdout.startswith("{"):
            output += json.dumps(json.loads(run.stdout), ensure_ascii=False)
        assert [line for line in hidden if line in output] == []


def test_scanner_on_path_is_found(tmp_path, mixed):
    fake = tmp_path / "fake.py"
    fake.write_text(FAKE_GHOSTRULES, "utf-8")
    folder = tmp_path / "bin"
    folder.mkdir()
    if os.name == "nt":
        (folder / "ghostrules.bat").write_text(f'@"{sys.executable}" "{fake}" %*\n', "utf-8")
    else:
        script = folder / "ghostrules"
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n', "utf-8")
        script.chmod(0o755)
    run = cli(folder, "--json")
    assert run.returncode == 0, run.stderr
    assert by_id(run)["ghostrules"] == by_id(mixed[1])["ghostrules"]


def test_output_option_writes_the_same_report_to_a_file(tmp_path, nothing):
    target = tmp_path / "report.json"
    run = cli(tmp_path, "--json", "--output", str(target))
    assert (run.returncode, run.stdout) == (0, ""), run.stderr
    saved, printed = json.loads(target.read_text("utf-8")), json.loads(nothing[1].stdout)
    assert saved.pop("date") and printed.pop("date")
    assert saved == printed


@pytest.mark.parametrize("value", ["ghostrules", "unknown=x.py", "ghostrules=no-such-file.py"])
def test_wrong_scanner_option_is_refused(value, tmp_path):
    run = cli(tmp_path, "--scanner", value)
    assert run.returncode == 2
    assert run.stdout == ""
    assert "argument --scanner" in run.stderr


if __name__ == "__main__":
    raise SystemExit(pytest.main(["-q", __file__]))
