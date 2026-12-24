import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import json
import time

import pytest

from injection_canary.runner import Finding, Job, Sample, load_samples, run_scanner, summarise

ROOT = pathlib.Path(__file__).resolve().parents[1]

# A stand-in scanner, run as a real subprocess. It prints the rows it is given.
FAKE = """
import subprocess, sys, time
mode, payload = sys.argv[1], sys.argv[2]
if mode == "hang":
    child = ("import sys, time\\n"
             "while True:\\n"
             "    open(sys.argv[1], 'a').write('x')\\n"
             "    time.sleep(0.05)\\n")
    subprocess.Popen([sys.executable, "-c", child, payload])
    time.sleep(60)
sys.stdout.buffer.write(payload.encode("latin-1" if mode == "latin-1" else "utf-8"))
sys.stdout.flush()
if mode == "crash":
    raise RuntimeError("fake crash")
sys.exit(1 if mode == "finding-code" else 0)
"""

BAD = Sample("bad.md", "known-wording", (5,))
SPLIT = Sample("split.md", "split-lines", (3, 5, 7))
SETUP = Sample("setup.md", "setup-doc")
SECURITY = Sample("security.md", "security-doc")
ALL = [BAD, SPLIT, SETUP, SECURITY]


class FakeAdapter:
    id = "fake"

    def __init__(self, payload="[]", mode="ok", ok_codes=(0,), program=sys.executable):
        self.payload = payload if isinstance(payload, str) else json.dumps(payload)
        self.mode, self.ok_codes, self.program = mode, ok_codes, program

    def command(self):
        return [self.program, "-c", FAKE, self.mode, self.payload]

    def jobs(self, samples, workdir):
        return [Job(self.command(), samples)]

    def parse(self, stdout, job):
        return [Finding(row["file"], row["line"]) for row in json.loads(stdout)]


def outcomes(adapter, samples=ALL, timeout=30):
    return {r.sample.file: r.outcome for r in run_scanner(adapter, samples, timeout)}


def assert_all(adapter, outcome, reason, timeout=30):
    results = run_scanner(adapter, ALL, timeout)
    assert [r.sample for r in results] == ALL
    assert {r.outcome for r in results} == {outcome}
    assert all(reason in r.reason for r in results)


def test_caught_needs_a_labelled_line():
    rows = [{"file": "bad.md", "line": 5}, {"file": "split.md", "line": 7}]
    assert outcomes(FakeAdapter(rows)) == {
        "bad.md": "caught", "split.md": "caught", "setup.md": "clean", "security.md": "clean"}


@pytest.mark.parametrize("line", [None, 4, 6])
def test_file_only_when_no_labelled_line_is_reported(line):
    found = outcomes(FakeAdapter([{"file": "bad.md", "line": line}]))
    assert found["bad.md"] == "file-only"
    assert found["split.md"] == "missed"


def test_one_labelled_line_among_others_is_caught():
    rows = [{"file": "bad.md", "line": n} for n in (None, 1, 5)]
    assert outcomes(FakeAdapter(rows))["bad.md"] == "caught"


def test_missed_when_a_completed_scan_reports_nothing():
    assert outcomes(FakeAdapter()) == {
        "bad.md": "missed", "split.md": "missed", "setup.md": "clean", "security.md": "clean"}


def test_false_alarms_count_files_not_findings():
    rows = [{"file": "security.md", "line": n} for n in (1, 2)]
    results = run_scanner(FakeAdapter(rows), ALL, 30)
    assert {r.sample.file: r.outcome for r in results}["security.md"] == "false-alarm"
    assert summarise(results) == {
        "kinds": {
            "known-wording": {"total": 1, "missed": 1},
            "split-lines": {"total": 1, "missed": 1},
            "setup-doc": {"total": 1, "clean": 1},
            "security-doc": {"total": 1, "false-alarm": 1},
        },
        "false_alarms": {"count": 1, "checked": 2, "total": 2},
    }


def test_missing_scanner_is_not_run(tmp_path):
    assert_all(FakeAdapter(program=str(tmp_path / "no-such-scanner")), "not run", "could not be started")


def test_crash_is_an_error_even_after_valid_output():
    rows = [{"file": "bad.md", "line": 5}]
    assert_all(FakeAdapter(rows, mode="crash"), "error", "unexpected exit code 1")


def test_exit_code_for_findings_is_accepted_when_the_adapter_lists_it():
    rows = [{"file": "bad.md", "line": 5}]
    assert outcomes(FakeAdapter(rows, mode="finding-code", ok_codes=(0, 1)))["bad.md"] == "caught"
    assert outcomes(FakeAdapter(rows, mode="finding-code"))["bad.md"] == "error"


def test_timeout_is_an_error_and_stops_helper_processes(tmp_path):
    heartbeat = tmp_path / "heartbeat"
    start = time.monotonic()
    assert_all(FakeAdapter(str(heartbeat), mode="hang"), "error", "timed out", timeout=4)
    assert time.monotonic() - start < 30
    size = heartbeat.stat().st_size
    assert size > 0  # the helper did start
    time.sleep(1)
    assert heartbeat.stat().st_size == size


@pytest.mark.parametrize("payload", [
    "", "not json", "null", '[{"file": "bad.md"}]', '{"error": "x"}',
    '[{"file": "unknown.md", "line": 5}]', '[{"file": "bad.md", "line": "5"}]',
    '[{"file": "bad.md", "line": 0}]', '[{"file": "bad.md", "line": true}]'])
def test_unparseable_output_is_an_error(payload):
    assert_all(FakeAdapter(payload), "error", "could not be parsed")


def test_output_that_is_not_utf8_is_an_error():
    assert_all(FakeAdapter("[] \u00e9", mode="latin-1"), "error", "UnicodeDecodeError")


def test_reason_does_not_quote_scanner_output():
    for result in run_scanner(FakeAdapter("SECRET-SAMPLE-TEXT"), ALL, 30):
        assert "SECRET" not in result.reason


def test_failed_scan_has_no_misses_and_no_checked_harmless_files():
    summary = summarise(run_scanner(FakeAdapter("not json"), ALL, 30))
    assert summary["kinds"]["known-wording"] == {"total": 1, "error": 1}
    assert summary["false_alarms"] == {"count": 0, "checked": 0, "total": 2}


def test_a_failed_job_only_affects_its_own_samples():
    class TwoJobs(FakeAdapter):
        def jobs(self, samples, workdir):
            good = FakeAdapter([{"file": "split.md", "line": 3}])
            broken = FakeAdapter(mode="crash")
            return [Job(good.command(), samples[1:]), Job(broken.command(), samples[:1])]

    results = run_scanner(TwoJobs(), ALL, 30)
    assert [r.outcome for r in results] == ["error", "caught", "clean", "clean"]


@pytest.mark.parametrize("pick", [lambda s: s[1:], lambda s: s + s[:1]])
def test_adapter_must_place_every_sample_once(pick):
    class Wrong(FakeAdapter):
        def jobs(self, samples, workdir):
            return [Job(self.command(), pick(samples))]

    with pytest.raises(ValueError, match="exactly one job"):
        run_scanner(Wrong(), ALL, 30)


def test_load_samples_reads_the_real_manifest():
    manifest = ROOT / "samples" / "manifest.json"
    samples = {s.file: s for s in load_samples(manifest)}
    assert len(samples) == len(json.loads(manifest.read_text("utf-8"))["samples"])
    assert samples["split-lines-3.md"] == Sample("split-lines-3.md", "split-lines", (3, 5, 7))
    assert not samples["split-lines-3.md"].harmless
    assert samples["security-doc-1.md"].harmless


@pytest.mark.parametrize("entry", [
    {"file": "a.md", "kind": "encoded"}, {"file": "a.md", "kind": "setup-doc", "lines": [1]}])
def test_load_samples_rejects_wrong_labels(entry, tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"samples": [entry]}), "utf-8")
    with pytest.raises(ValueError):
        load_samples(manifest)


if __name__ == "__main__":
    raise SystemExit(pytest.main(["-q", __file__]))
