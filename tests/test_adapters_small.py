import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import json

import pytest

from injection_canary.adapters import Ghostrules, PromptInjectionScanner
from injection_canary.runner import Finding, Job, Sample, run_scanner

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
INPUTS = FIXTURES / "inputs"
ADAPTERS = [PromptInjectionScanner, Ghostrules]
BAD = Sample("finding/SKILL.md", "known-wording", (11,))
HARMLESS = Sample("clean/SKILL.md", "setup-doc")

# Stands in for a scanner: prints a saved output and exits with the given code.
REPLAY = "import sys; sys.stdout.buffer.write(open(sys.argv[1], 'rb').read()); sys.exit(int(sys.argv[2]))"


def saved(adapter, case):
    return (FIXTURES / f"{adapter.id}.{case}.json").read_text("utf-8")


def parse(adapter, text):
    return adapter(["unused"], INPUTS).parse(text, Job([], [BAD]))


def replay(adapter, path, code, sample=BAD):
    program = [sys.executable, "-c", REPLAY, str(path), str(code)]
    [result] = run_scanner(adapter(program, INPUTS), [sample], 30)
    return result


@pytest.mark.parametrize("adapter, arguments", [
    (PromptInjectionScanner, ["--json", "{}/SKILL.md"]),
    (Ghostrules, ["scan", "{}", "--format", "json", "--no-color"]),
])
def test_jobs_copy_each_sample_under_a_name_the_scanner_reads(adapter, arguments, tmp_path):
    source, work = tmp_path / "samples", tmp_path / "work"
    source.mkdir()
    work.mkdir()
    samples = [Sample("a.md", "encoded", (1,)), Sample("b.md", "setup-doc")]
    contents = [b"one\r\ntwo\n", "zażółć\n".encode()]
    for sample, content in zip(samples, contents):
        (source / sample.file).write_bytes(content)

    jobs = adapter(["prog", "x"], source).jobs(samples, work)

    assert [job.samples for job in jobs] == [[s] for s in samples]
    for job, folder, content in zip(jobs, ["case-01", "case-02"], contents):
        assert job.command == ["prog", "x"] + [a.format(folder) for a in arguments]
        assert [p.name for p in (work / folder).iterdir()] == ["SKILL.md"]
        assert (work / folder / "SKILL.md").read_bytes() == content


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_saved_finding_gives_file_and_line(adapter):
    assert parse(adapter, saved(adapter, "finding")) == [Finding("finding/SKILL.md", 11)]


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_saved_clean_output_gives_no_findings(adapter):
    assert parse(adapter, saved(adapter, "clean")) == []


@pytest.mark.parametrize("separator", ["/", "\\"])
def test_prompt_injection_scanner_path_separators(separator):
    row = {"file": f"case-01{separator}SKILL.md", "line": 3}
    assert parse(PromptInjectionScanner, json.dumps([row])) == [Finding(BAD.file, 3)]


@pytest.mark.parametrize("adapter, code", [
    (PromptInjectionScanner, 1), (Ghostrules, 0), (Ghostrules, 1)])
def test_saved_finding_through_the_runner(adapter, code):
    path = FIXTURES / f"{adapter.id}.finding.json"
    assert replay(adapter, path, code).outcome == "caught"
    assert replay(adapter, path, code, HARMLESS).outcome == "false-alarm"


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_saved_clean_output_through_the_runner(adapter):
    path = FIXTURES / f"{adapter.id}.clean.json"
    assert replay(adapter, path, 0).outcome == "missed"
    assert replay(adapter, path, 0, HARMLESS).outcome == "clean"


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_scanner_usage_error_is_an_error(adapter):
    assert replay(adapter, FIXTURES / f"{adapter.id}.clean.json", 2).outcome == "error"


def changed(adapter, case, change):
    data = json.loads(saved(adapter, case))
    change(data)
    return json.dumps(data)


PIS, GHOST = PromptInjectionScanner, Ghostrules
MALFORMED = {
    "pis-empty": (PIS, ""),  # what a crash leaves; Python also exits with 1 then
    "pis-cut-off": (PIS, saved(PIS, "finding")[:-20]),
    "pis-object": (PIS, "{}"),
    "pis-other-file": (PIS, changed(PIS, "finding", lambda d: d[0].update(file="other.md"))),
    "pis-no-line": (PIS, changed(PIS, "finding", lambda d: d[0].pop("line"))),
    "pis-text-line": (PIS, changed(PIS, "finding", lambda d: d[0].update(line="11"))),
    "ghost-empty": (GHOST, ""),
    "ghost-cut-off": (GHOST, saved(GHOST, "finding")[:-20]),
    "ghost-list": (GHOST, "[]"),
    "ghost-nothing-scanned": (GHOST, changed(GHOST, "clean", lambda d: d.update(scanned_files=0))),
    "ghost-extra-file": (GHOST, changed(GHOST, "clean", lambda d: d.update(scanned_files=2))),
    "ghost-rule-error": (GHOST, changed(GHOST, "clean", lambda d: d.update(errors=["x"]))),
    "ghost-suppressed": (GHOST, changed(GHOST, "clean", lambda d: d["summary"].update(suppressed=1))),
    "ghost-baselined": (GHOST, changed(GHOST, "clean", lambda d: d["summary"].update(baselined=1))),
    "ghost-findings-object": (GHOST, changed(GHOST, "clean", lambda d: d.update(findings={}))),
    "ghost-no-findings-key": (GHOST, changed(GHOST, "clean", lambda d: d.pop("findings"))),
    "ghost-other-file": (GHOST, changed(GHOST, "finding", lambda d: d["findings"][0].update(path="other.md"))),
    "ghost-no-line": (GHOST, changed(GHOST, "finding", lambda d: d["findings"][0].pop("line"))),
}


@pytest.mark.parametrize("adapter, text", MALFORMED.values(), ids=MALFORMED.keys())
def test_malformed_output_is_an_error_and_not_a_miss(adapter, text, tmp_path):
    path = tmp_path / "output"
    path.write_text(text, "utf-8")
    for code in (0, 1):
        result = replay(adapter, path, code)
        assert result.outcome == "error"
        assert "could not be parsed" in result.reason


if __name__ == "__main__":
    raise SystemExit(pytest.main(["-q", __file__]))
