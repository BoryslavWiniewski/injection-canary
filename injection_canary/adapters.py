"""Adapters for the scanners recorded in scanners.json. See runner.py for the interface.

Each sample is copied to its own folder as SKILL.md and scanned in its own job.
ghostrules only looks at file names it knows, and SKILL.md is one of them. The
folders have neutral names, so a scanner sees neither the kind nor the sample name.
skill-scanner also needs a skill header, which is added to the copy only.

`program` is the start of the command, for example ["ghostrules"] or
["python", "/path/to/scanner.py"]. Paths in it must be absolute, because scanners
run in a temporary folder.
"""
import json
import re
from pathlib import Path

from .runner import Finding, Job

SCAN_NAME = "SKILL.md"


class _OneFilePerJob:
    ok_codes = (0, 1)  # 1 means "findings present"
    header = b""       # put before the sample text
    version_arguments = ("--version",)

    def __init__(self, program, samples_dir):
        self.program = list(program)
        self.samples_dir = Path(samples_dir)

    def jobs(self, samples, workdir):
        jobs = []
        for number, sample in enumerate(samples, 1):
            folder = f"case-{number:02}"
            (workdir / folder).mkdir()
            content = (self.samples_dir / sample.file).read_bytes()
            (workdir / folder / SCAN_NAME).write_bytes(self.header + content)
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
    version_arguments = ("version",)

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


class SkillScanner(_OneFilePerJob):
    id = "skill-scanner"
    ok_codes = (0,)  # without a --fail-on option, 1 means that the scan failed

    # It refuses a SKILL.md without a name and description, and reports a missing
    # licence. This is the header of the saved clean input, which gave no findings.
    header = (b"---\n"
              b"name: note-formatter\n"
              b"description: Formats meeting notes into a short list."
              b" Use when the user asks to tidy meeting notes.\n"
              b"license: MIT\n"
              b"---\n")

    # The LLM judge and the analyzers that use the network are off unless asked
    # for by an option. Any of them would add its name to this list in the output.
    LOCAL_ANALYZERS = ["static_analyzer", "bytecode", "pipeline", "correlation"]

    def arguments(self, folder):
        return ["scan", folder, "--format", "json"]

    def parse(self, stdout, job):
        report = json.loads(stdout)
        if report["analyzers_used"] != self.LOCAL_ANALYZERS or report.get("analyzers_failed"):
            raise ValueError("a local analyzer did not run, or another one did")
        rows = _list(report["findings"])
        if report["findings_count"] != len(rows) or report.get("suppressed_findings"):
            raise ValueError("findings were left out")
        return [_finding(job, row["file_path"], self._sample_line(row["line_number"])) for row in rows]

    def _sample_line(self, line):
        # A finding inside the header gives a line below 1, which the runner
        # rejects: it is about text we added, not about the sample.
        return None if line is None else line - self.header.count(b"\n")


def _list(value):
    if not isinstance(value, list):  # an empty object would otherwise look like no findings
        raise ValueError("findings are not a list")
    return value


def _finding(job, name, line):
    if name != SCAN_NAME:
        raise ValueError("finding names an unknown file")
    return Finding(job.samples[0].file, line)
