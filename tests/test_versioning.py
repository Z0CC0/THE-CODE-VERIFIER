import re
import sys
from pathlib import Path

import pytest

from tcv import __version__
from tcv.versioning import is_valid, next_version

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("cur,nxt", [
    ("0.1.0", "0.1.1"), ("0.1.1", "0.1.2"), ("0.1.9", "0.2.0"), ("1.1.9", "1.2.0"), ("1.2.0", "1.2.1"),
    ("0.9.9", "1.1.0"), ("1.1.0", "1.1.1"), ("1.9.9", "2.1.0"),
])
def test_next_version(cur, nxt):
    assert next_version(cur) == nxt


def test_is_valid():
    assert is_valid("0.1.0") and is_valid("0.1.1") and is_valid("1.1.0") and is_valid("0.9.9") and is_valid("1.2.0")
    assert not is_valid("1.0.0") and not is_valid("0.10.1") and not is_valid("x")


def test_project_version_consistent():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', text, re.M).group(1)
    assert version == __version__ and is_valid(version)
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{version}]" in changelog, "manca la voce del CHANGELOG per la versione corrente"


def test_release_notes_parser():
    sys.path.insert(0, str(ROOT / "scripts"))
    from release_notes import parse_changelog
    text = ("# C\n\n## [0.1.1] - d\n\n### In short\n\nuna\nfrase\n\n- b\n  c\n\n### Added\n- x\n\n"
            "## [0.1.0] - d\n\nCommit: abc1234\n\n### In short\n\n- a\n")
    r = parse_changelog(text)
    assert [x["version"] for x in r] == ["0.1.1", "0.1.0"]
    assert r[0]["commit"] is None and r[0]["notes"] == "una frase\n\n- b c"
    assert r[1]["commit"] == "abc1234" and r[1]["notes"] == "- a"


def test_new_releases_are_short():
    """One sentence and at most 8 points: the rest is in the changelog (the versions up to 1.2.1 keep theirs)."""
    sys.path.insert(0, str(ROOT / "scripts"))
    from release_notes import parse_changelog
    for r in parse_changelog((ROOT / "CHANGELOG.md").read_text(encoding="utf-8")):
        if tuple(map(int, r["version"].split("."))) > (1, 2, 1):
            assert r["notes"].count("\n- ") <= 8, r["version"]


def test_the_public_pages_are_in_english():
    """README, changelog and precision page are read on GitHub: in English, apart from code and quoted texts."""
    italiane = re.compile(r"\b(il|gli|che|una|della|delle|sono|quando|anche|questo|perche'|nel|dei|piu')(?![\w-])")
    for nome in ("README.md", "CHANGELOG.md", "PRECISION.md"):
        testo = (ROOT / nome).read_text(encoding="utf-8")
        testo = re.sub(r"```.*?```", "", testo, flags=re.DOTALL)
        testo = re.sub(r"`[^`\n]*`|«[^»\n]*»|\"[^\"\n]*\"", "", testo)
        trovate = [(n, m.group(0)) for n, riga in enumerate(testo.splitlines(), 1) for m in italiane.finditer(riga)]
        assert trovate == [], nome


def test_every_version_has_release_notes():
    sys.path.insert(0, str(ROOT / "scripts"))
    from release_notes import parse_changelog
    for r in parse_changelog((ROOT / "CHANGELOG.md").read_text(encoding="utf-8")):
        assert len(r["notes"]) > 60, f"{r['version']}: manca «### In short»"


def test_publish_creates_missing_and_updates_changed(monkeypatch):
    import json
    import subprocess
    sys.path.insert(0, str(ROOT / "scripts"))
    import release_notes as rn
    rels = [{"version": v, "commit": None, "notes": f"nota {v}"} for v in ("0.1.3", "0.1.2", "0.1.1", "0.1.0")]
    same = {"tag": "v0.1.1", "name": "0.1.1", "body": rn.release_body(rels[2], "0.1.0").replace("\n", "\r\n")}
    old = {"tag": "v0.1.0", "name": "v0.1.0", "body": "vecchia"}
    calls = []

    def fake(*cmd):
        if cmd[1] == "release":
            calls.append((cmd[2], cmd[3], cmd[-1]))
        return subprocess.CompletedProcess(cmd, 0, json.dumps(same) + "\n" + json.dumps(old) + "\n", "")

    monkeypatch.setattr(rn, "_run", fake)
    assert rn.publish(rels, {"v0.1.2", "v0.1.1", "v0.1.0"}) == 0  # 0.1.3 has no tag yet
    assert calls == [("edit", "v0.1.0", "--verify-tag"), ("create", "v0.1.2", "--latest=true")]
