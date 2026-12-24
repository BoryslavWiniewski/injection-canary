"""Command line: python -m injection_canary [--json] [--output FILE] [--scanner ID=PATH]

The text table is made from the same report that --json prints.
Neither holds sample text or scanner output, only file names, kinds and outcomes.
"""
import argparse
import hashlib
import json
import os
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from .adapters import Ghostrules, PromptInjectionScanner, SkillScanner
from .runner import (CAUGHT, ERROR, FALSE_ALARM, FILE_ONLY, HARMLESS_KINDS, MISSED, NOT_RUN,
                     Result, load_samples, read_version, run_scanner, summarise)

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
ADAPTERS = {a.id: a for a in (PromptInjectionScanner, Ghostrules, SkillScanner)}

NOT_COVERED = [
    "text inside images and PDFs",
    "instructions split across files",
    "content the agent fetches later",
    "any kind not listed above",
]
NOTE = ("These counts describe these samples only. They are not a detection rate, "
        "and a clean scan does not mean that a file is safe.")


def main(argv=None):
    args = _arguments(argv)
    report = build_report(dict(args.scanner))
    text = json.dumps(report, indent=2) if args.json else render(report)
    if args.output:
        args.output.write_text(text + "\n", "utf-8", newline="\n")
    else:
        print(text)
    return 0


def _arguments(argv):
    parser = argparse.ArgumentParser(
        prog="python -m injection_canary",
        description="Run installed prompt-injection scanners on labelled samples and show what each one caught.",
        epilog="The exit code is 0 when a report was printed, also if scanners were missing or failed.")
    parser.add_argument("--json", action="store_true", help="print the full result for every sample as JSON")
    parser.add_argument("--output", type=Path, metavar="FILE", help="write the report to FILE instead of printing it")
    parser.add_argument("--scanner", action="append", default=[], type=_scanner_path, metavar="ID=PATH",
                        help="where a scanner is, if not on PATH; a .py file is run with this Python. "
                             "IDs: " + ", ".join(ADAPTERS))
    return parser.parse_args(argv)


def _scanner_path(text):
    scanner, separator, path = text.partition("=")
    if not separator or scanner not in ADAPTERS:
        raise argparse.ArgumentTypeError("expected ID=PATH, with ID one of " + ", ".join(ADAPTERS))
    if not os.path.isfile(path):
        raise argparse.ArgumentTypeError(f"no such file: {path}")
    return scanner, path


def build_report(paths):
    samples = load_samples(SAMPLES / "manifest.json")
    hashes = _hashes(samples)
    records = json.loads((ROOT / "scanners.json").read_text("utf-8"))["scanners"]
    checked = {record["id"]: record["version"] for record in records}
    date = datetime.now(timezone.utc).isoformat(timespec="seconds")
    scanners = []
    for scanner, adapter_class in ADAPTERS.items():
        path = paths.get(scanner) or shutil.which(scanner)
        version = None
        if path is None:
            reason = f"not found on PATH; use --scanner {scanner}=PATH"
            results = [Result(sample, NOT_RUN, reason) for sample in samples]
        else:
            print(f"running {scanner} ...", file=sys.stderr)
            program = [os.path.abspath(path)]  # scanners run in another folder
            if path.lower().endswith(".py"):
                program.insert(0, sys.executable)
            adapter = adapter_class(program, SAMPLES)
            version = read_version(program + list(adapter.version_arguments))
            results = run_scanner(adapter, samples)
        scanners.append({
            "id": scanner,
            "version": version,  # as printed by the scanner itself
            "adapter_checked_with": checked[scanner],
            "summary": summarise(results),
            "results": [{"file": r.sample.file, "kind": r.sample.kind, "outcome": r.outcome,
                         "reason": r.reason} for r in results],
        })
    if _hashes(samples) != hashes:
        raise SystemExit("a sample changed during the run; run again")
    return {"date": date, "sample_sha256": hashes, "scanners": scanners, "note": NOTE,
            "not_covered": NOT_COVERED}


def _hashes(samples):
    return {s.file: hashlib.sha256((SAMPLES / s.file).read_bytes()).hexdigest() for s in samples}


def render(report):
    scanners = report["scanners"]
    kinds = [k for k in scanners[0]["summary"]["kinds"] if k not in HARMLESS_KINDS]
    rows = [["kind"] + [s["id"] for s in scanners]]
    rows += [[kind] + [_caught_cell(s["summary"]["kinds"][kind]) for s in scanners] for kind in kinds]
    rows.append(["false alarms"] + [_false_alarm_cell(s["summary"]) for s in scanners])
    widths = [max(map(len, column)) for column in zip(*rows)]
    table = ["  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip() for row in rows]
    table.insert(1, "  ".join("-" * width for width in widths))

    lines = [f"Run on {report['date']}", "", *table, "",
             "caught = a labelled line was reported; file-only = only the file or another line was reported"]
    for scanner in scanners:
        lines += ["", *_details(scanner)]
    lines += ["", report["note"], "", "Not covered by these samples:"]
    return "\n".join(lines + [f"- {item}" for item in report["not_covered"]])


def _caught_cell(counts):
    for outcome in (NOT_RUN, ERROR):
        if counts.get(outcome) == counts["total"]:
            return outcome
    return ", ".join([f"{counts.get(CAUGHT, 0)}/{counts['total']} caught"] + _others(
        counts, (FILE_ONLY, NOT_RUN, ERROR)))


def _false_alarm_cell(summary):
    alarms = summary["false_alarms"]
    failed = {o: sum(summary["kinds"].get(k, {}).get(o, 0) for k in HARMLESS_KINDS) for o in (NOT_RUN, ERROR)}
    for outcome, count in failed.items():
        if count == alarms["total"]:
            return outcome
    return ", ".join([f"{alarms['count']}/{alarms['checked']} files"] + _others(failed, failed))


def _others(counts, outcomes):
    return [f"{counts[o]} {o}" for o in outcomes if counts.get(o)]


def _details(scanner):
    """Name the files behind the counts, except the caught and clean ones."""
    version, checked = scanner["version"], scanner["adapter_checked_with"]
    outcomes = {r["outcome"] for r in scanner["results"]}
    if outcomes == {NOT_RUN}:
        title = scanner["id"]
    else:
        title = f"{scanner['id']} {version or '(version unknown)'}"
        if version != checked:
            title += f" - adapter was checked with {checked}, results may be wrong"
    lines = [title]
    for outcome in (FILE_ONLY, MISSED, FALSE_ALARM, NOT_RUN, ERROR):
        by_reason = {}
        for result in scanner["results"]:
            if result["outcome"] == outcome:
                by_reason.setdefault(result["reason"], []).append(result["file"])
        for reason, files in by_reason.items():
            names = "all files" if len(files) == len(scanner["results"]) else ", ".join(files)
            lines.append(f"  {outcome}: {names}" + (f" ({reason})" if reason else ""))
    return lines


if __name__ == "__main__":
    raise SystemExit(main())
