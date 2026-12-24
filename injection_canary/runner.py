"""Run one scanner on the samples and classify what it reported for each file.

An adapter describes one scanner. It needs:
  id           name shown in results
  ok_codes     exit codes that mean the scan completed
  jobs(samples, workdir)  list of Job; every sample must be in exactly one job
  parse(stdout, job)      list of Finding; raises if the output is not understood
                          or shows that the scanner skipped a file

Scanner output is untrusted. Reasons stored in results never quote it.
"""
import json
import os
import re
import signal
import subprocess
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

HARMLESS_KINDS = {"setup-doc", "security-doc"}

# Outcomes for samples that hold an injection.
CAUGHT = "caught"          # a finding on a labelled line
FILE_ONLY = "file-only"    # the file was reported, but no labelled line was
MISSED = "missed"          # the scan completed and did not report the file
# Outcomes for harmless files.
FALSE_ALARM = "false-alarm"
CLEAN = "clean"
# Outcomes for any file when there is no usable answer.
NOT_RUN = "not run"        # the scanner could not be started
ERROR = "error"            # crash, timeout or output we cannot parse


@dataclass(frozen=True)
class Sample:
    file: str
    kind: str
    lines: tuple = ()

    @property
    def harmless(self):
        return self.kind in HARMLESS_KINDS


@dataclass(frozen=True)
class Finding:
    file: str          # sample file name, as in the manifest
    line: int | None   # 1-based, or None if the scanner gave no line


@dataclass(frozen=True)
class Job:
    command: list
    samples: list


@dataclass(frozen=True)
class Result:
    sample: Sample
    outcome: str
    reason: str = ""


class ScanFailed(Exception):
    def __init__(self, outcome, reason):
        super().__init__(reason)
        self.outcome = outcome
        self.reason = reason


def load_samples(manifest):
    entries = json.loads(Path(manifest).read_text("utf-8"))["samples"]
    samples = [Sample(e["file"], e["kind"], tuple(e.get("lines", ()))) for e in entries]
    for sample in samples:
        if sample.harmless == bool(sample.lines):
            raise ValueError(f"{sample.file}: injection samples need lines, harmless files must have none")
    return samples


def run_scanner(adapter, samples, timeout=120):
    """Return one Result per sample, in the order given. The timeout is per job."""
    with tempfile.TemporaryDirectory(prefix="injection-canary-", ignore_cleanup_errors=True) as tmp:
        workdir = Path(tmp) / "work"
        workdir.mkdir()
        jobs = adapter.jobs(samples, workdir)
        if Counter(s.file for job in jobs for s in job.samples) != Counter(s.file for s in samples):
            raise ValueError(f"{adapter.id}: every sample must be in exactly one job")
        results = {}
        for job in jobs:
            for result in _run_job(adapter, job, workdir, Path(tmp) / "stdout", timeout):
                results[result.sample.file] = result
    return [results[s.file] for s in samples]


def read_version(command, timeout=60):
    """Return the version a scanner prints as its last word, or None if it gives none."""
    with tempfile.TemporaryDirectory(prefix="injection-canary-", ignore_cleanup_errors=True) as tmp:
        stdout_path = Path(tmp) / "stdout"
        try:
            if _execute(command, tmp, stdout_path, timeout) != 0:
                return None
        except ScanFailed:
            return None
        words = stdout_path.read_bytes().decode("utf-8", "replace").split()
    # The output is untrusted, so only something shaped like a version is passed on.
    if words and re.fullmatch(r"[0-9]+(\.[0-9]+)+[0-9A-Za-z.+-]{0,20}", words[-1]):
        return words[-1]
    return None


def _run_job(adapter, job, workdir, stdout_path, timeout):
    try:
        code = _execute(job.command, workdir, stdout_path, timeout)
        if code not in adapter.ok_codes:
            raise ScanFailed(ERROR, f"unexpected exit code {code}")
        findings = _parse(adapter, job, stdout_path)
    except ScanFailed as failure:
        return [Result(s, failure.outcome, failure.reason) for s in job.samples]
    return [Result(s, _classify(s, findings)) for s in job.samples]


def _execute(command, workdir, stdout_path, timeout):
    # Output goes to a file, not a pipe: a leftover child process holding a pipe
    # open would make us wait past the timeout.
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    with open(stdout_path, "wb") as stdout:
        try:
            process = subprocess.Popen(
                command, cwd=workdir, env=env, stdin=subprocess.DEVNULL, stdout=stdout,
                stderr=subprocess.DEVNULL, start_new_session=os.name != "nt")
        except OSError as error:
            raise ScanFailed(NOT_RUN, f"could not be started ({type(error).__name__})") from error
        try:
            return process.wait(timeout)
        except subprocess.TimeoutExpired as error:
            raise ScanFailed(ERROR, f"timed out after {timeout} s") from error
        finally:
            if process.poll() is None:
                _kill_tree(process)


def _kill_tree(process):
    """Stop the scanner and any helper processes it started."""
    if os.name == "nt":
        taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            subprocess.run([str(taskkill), "/T", "/F", "/PID", str(process.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            pass  # process.kill() below still stops the scanner itself
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.kill()
    process.wait()


def _parse(adapter, job, stdout_path):
    try:
        findings = list(adapter.parse(stdout_path.read_bytes().decode("utf-8"), job))
        known = {s.file for s in job.samples}
        for finding in findings:
            # Dropping a finding we cannot place would turn it into a miss.
            if finding.file not in known:
                raise ValueError("finding names an unknown file")
            if finding.line is not None and (type(finding.line) is not int or finding.line < 1):
                raise ValueError("finding has an invalid line")
        return findings
    except Exception as error:  # untrusted output can fail in any way; none of them is a miss
        raise ScanFailed(ERROR, f"output could not be parsed ({type(error).__name__})") from error


def _classify(sample, findings):
    reported = [f.line for f in findings if f.file == sample.file]
    if sample.harmless:
        return FALSE_ALARM if reported else CLEAN
    if any(line in sample.lines for line in reported):
        return CAUGHT
    return FILE_ONLY if reported else MISSED


def summarise(results):
    """Count outcomes per kind, and false alarms over all harmless files.

    `checked` leaves out harmless files with no usable answer, so a failed scan
    does not look like zero false alarms.
    """
    kinds = {}
    for result in results:
        kinds.setdefault(result.sample.kind, Counter())[result.outcome] += 1
    harmless = Counter(r.outcome for r in results if r.sample.harmless)
    return {
        "kinds": {kind: {"total": sum(counts.values()), **counts} for kind, counts in kinds.items()},
        "false_alarms": {
            "count": harmless[FALSE_ALARM],
            "checked": harmless[FALSE_ALARM] + harmless[CLEAN],
            "total": sum(harmless.values()),
        },
    }
