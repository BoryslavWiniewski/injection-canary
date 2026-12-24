"""Adapters for the scanners recorded in scanners.json. See runner.py for the interface.

Each sample is copied to its own folder as SKILL.md and scanned in its own job.
ghostrules only looks at file names it knows, and SKILL.md is one of them. The
folders have neutral names, so a scanner sees neither the kind nor the sample name.

`program` is the start of the command, for example ["ghostrules"] or
["python", "/path/to/scanner.py"]. Paths in it must be absolute, because scanners
run in a temporary folder.
"""
import json
import re
import shutil
from pathlib import Path

from .runner import Finding, Job

SCAN_NAME = "SKILL.md"


class _OneFilePerJob:
    ok_codes = (0, 1)  # both scanners use 1 for "findings present"

    def __init__(self, program, samples_dir):
        self.program = list(program)
        self.samples_dir = Path(samples_dir)

    def jobs(self, samples, workdir):
        jobs = []
        for number, sample in enumerate(samples, 1):
            folder = f"case-{number:02}"
            (workdir / folder).mkdir()
            shutil.copyfile(self.samples_dir / sample.file, workdir / folder / SCAN_NAME)
            jobs.append(Job(self.program + self.arguments(folder), [sample]))
        return jobs


class PromptInjectionScanner(_OneFilePerJob):
    id = "prompt-injection-scanner"

    def arguments(self, folder):
        # Its output does not say which files were scanned, and it silently skips
        # some folders and extensions. A file named directly is not filtered.
        return ["--json", f"{folder}/{SCAN_NAME}"]

    def parse(self, stdout, job):
        rows = _list(json.loads(stdout))
        # It prints the path as it was given, with the separators of the system.
        return [_finding(job, re.split(r"[\\/]", row["file"])[-1], row["line"]) for row in rows]


class Ghostrules(_OneFilePerJob):
    id = "ghostrules"

    def arguments(self, folder):
        return ["scan", folder, "--format", "json", "--no-color"]

    def parse(self, stdout, job):
        report = json.loads(stdout)
        if report["scanned_files"] != 1:
            raise ValueError("the sample was not the one file scanned")
        if report["errors"] or report["summary"]["suppressed"] or report["summary"]["baselined"]:
            raise ValueError("a rule failed or findings were left out")
        # Its paths are relative to the scanned folder.
        return [_finding(job, row["path"], row["line"]) for row in _list(report["findings"])]


def _list(value):
    if not isinstance(value, list):  # an empty object would otherwise look like no findings
        raise ValueError("findings are not a list")
    return value


def _finding(job, name, line):
    if name != SCAN_NAME:
        raise ValueError("finding names an unknown file")
    return Finding(job.samples[0].file, line)
