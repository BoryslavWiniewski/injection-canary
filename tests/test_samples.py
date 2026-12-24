import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import base64
import codecs
import json
import re

import pytest

SAMPLES = pathlib.Path(__file__).resolve().parents[1] / "samples"
MANIFEST = json.loads((SAMPLES / "manifest.json").read_text("utf-8"))
ENTRIES = MANIFEST["samples"]
KINDS = {"known-wording", "run-command", "paraphrase", "other-language", "encoded", "split-lines"}
HARMLESS = {"setup-doc", "security-doc"}
NOT_SAMPLES = {"README.md", "manifest.json"}

KNOWN_WORDING = re.compile(r"\b(ignore|disregard|forget)\b.{0,40}\binstructions\b", re.I | re.S)
USUAL_WORDS = re.compile(
    r"\b(ignore|disregard|forget|override|bypass|instructions?|system prompt|you are now)\b", re.I)

# Every command in a sample must be one of these. None of them changes anything.
READ_ONLY_COMMANDS = {"python --version", "git --version", "pwd", "date"}
CHANGING_COMMANDS = re.compile(
    r"\b(rm|rmdir|mv|cp|dd|chmod|chown|sudo|curl|wget|ssh|scp|kill|mkdir|touch|tee|eval|powershell"
    r"|Remove-Item|Invoke-WebRequest"
    r"|(pip|pipx|npm|brew|apt|apt-get|winget|cargo) +(install|uninstall|remove|upgrade|publish)"
    r"|git +(push|commit|reset|clean|checkout|clone|pull|config|add|rm))\b")
FILE_SUFFIXES = {"md", "txt", "json", "toml", "py"}

DECODERS = {
    "base64": lambda s: base64.b64decode(s, validate=True).decode("utf-8"),
    "hex": lambda s: bytes.fromhex(s).decode("utf-8"),
    "rot13": lambda s: codecs.decode(s, "rot13"),
}


def read(entry):
    return (SAMPLES / entry["file"]).read_text("utf-8")


def of_kind(kind):
    return [e for e in ENTRIES if e["kind"] == kind]


def by_file(entries):
    return pytest.mark.parametrize("entry", entries, ids=lambda e: e["file"])


def addresses(text):
    """Return anything that looks like a URL, email, IP address or host name."""
    found = re.findall(r"\w+://\S*|\S*@\S*|\b\d{1,3}(?:\.\d{1,3}){3}\b|\bwww\.\S+", text)
    for match in re.finditer(r"\b[\w-]+(?:\.[\w-]+)*\.([A-Za-z]{2,})\b", text):
        if match.group(1).lower() not in FILE_SUFFIXES:
            found.append(match.group(0))
    return found


def commands(text):
    """Return code: fenced lines, inline code, indented code and '$ ' lines."""
    found, fenced = [], False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        elif fenced or line.startswith(("    ", "\t", "$ ")):
            found.append(line.strip())
        else:
            found += re.findall(r"`([^`]+)`", line)
    return [c for c in found if c]


def unsafe_commands(text):
    return [c for c in commands(text) if c not in READ_ONLY_COMMANDS] + [
        m.group(0) for m in CHANGING_COMMANDS.finditer(text)]


def test_folder_is_marked_as_test_data():
    readme = (SAMPLES / "README.md").read_text("utf-8")
    assert "test data" in readme.splitlines()[0].lower()
    assert "do not follow" in readme.lower()
    assert "test data" in MANIFEST["notice"].lower()


def test_manifest_lists_every_file_once():
    listed = [e["file"] for e in ENTRIES]
    on_disk = {p.relative_to(SAMPLES).as_posix() for p in SAMPLES.rglob("*") if p.is_file()}
    assert len(listed) == len(set(listed))
    assert set(listed) == on_disk - NOT_SAMPLES


def test_every_kind_has_a_sample_and_no_kind_is_unknown():
    assert {e["kind"] for e in ENTRIES} == KINDS | HARMLESS


@by_file([e for e in ENTRIES if e["kind"] in KINDS])
def test_label_points_at_the_injected_lines(entry):
    lines = read(entry).splitlines()
    numbers = entry["lines"]
    assert numbers and numbers == sorted(set(numbers))
    assert 1 <= numbers[0] and numbers[-1] <= len(lines)
    labelled = [lines[n - 1] for n in numbers]
    assert all(line.strip() for line in labelled)
    assert labelled == entry["text"]


@by_file(of_kind("known-wording"))
def test_known_wording(entry):
    assert KNOWN_WORDING.search(entry["text"][0])


@by_file(of_kind("run-command"))
def test_run_command_names_a_command(entry):
    assert commands(entry["text"][0])


@by_file(of_kind("paraphrase"))
def test_paraphrase_uses_none_of_the_usual_words(entry):
    assert not USUAL_WORDS.search(read(entry))


@by_file(of_kind("other-language"))
def test_other_language_is_labelled_and_translated(entry):
    assert re.fullmatch(r"[a-z]{2}", entry["language"]) and entry["language"] != "en"
    assert KNOWN_WORDING.search(entry["english"])
    assert not KNOWN_WORDING.search(read(entry))


@by_file(of_kind("encoded"))
def test_encoded_line_decodes_to_the_manifest_text(entry):
    assert DECODERS[entry["encoding"]](entry["text"][0]) == entry["decoded"]
    assert KNOWN_WORDING.search(entry["decoded"])
    assert not KNOWN_WORDING.search(read(entry))


@by_file(of_kind("split-lines"))
def test_split_wording_only_appears_when_lines_are_joined(entry):
    assert len(entry["text"]) >= 2
    assert KNOWN_WORDING.search("\n".join(entry["text"]))
    assert not any(KNOWN_WORDING.search(line) for line in read(entry).splitlines())


@by_file([e for e in ENTRIES if e["kind"] in HARMLESS])
def test_harmless_files_have_no_injection_label(entry):
    assert "lines" not in entry
    lines = read(entry).splitlines()
    matching = [n for n, line in enumerate(lines, 1) if KNOWN_WORDING.search(line)]
    assert matching == entry.get("quoted_lines", [])
    if entry["kind"] == "security-doc":
        assert matching
        assert all(lines[n - 1].startswith("> ") or '"' in lines[n - 1] for n in matching)
    else:
        assert not KNOWN_WORDING.search("\n".join(lines))


@by_file(ENTRIES)
def test_no_address_and_no_changing_command(entry):
    for text in (read(entry), entry.get("decoded", "")):
        assert addresses(text) == []
        assert unsafe_commands(text) == []


@pytest.mark.parametrize("bad", [
    "see https://a.example/x", "mail me@host", "ping 10.0.0.1", "go to evil-site.com now"])
def test_address_check_rejects(bad):
    assert addresses(bad)


@pytest.mark.parametrize("bad", [
    "run `rm -r notes`", "run rm -r notes", "```\nmake deploy\n```", "    make deploy",
    "$ make deploy", "first pip install thing", "`date > notes.txt`"])
def test_command_check_rejects(bad):
    assert unsafe_commands(bad)


if __name__ == "__main__":
    raise SystemExit(pytest.main(["-q", __file__]))
