import re
import sys
from pathlib import Path

import pytest

from tcv import __version__
from tcv.versioning import is_valid, next_version

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("cur,nxt", [
    ("0.1.0", "0.1.1"), ("0.1.1", "0.1.2"), ("0.1.9", "0.2.1"), ("0.2.9", "0.3.1"),
    ("0.9.9", "1.1.0"), ("1.1.0", "1.1.1"), ("1.9.9", "2.1.0"),
])
def test_next_version(cur, nxt):
    assert next_version(cur) == nxt


def test_is_valid():
    assert is_valid("0.1.0") and is_valid("0.1.1") and is_valid("1.1.0") and is_valid("0.9.9")
    assert not is_valid("0.2.0") and not is_valid("1.0.0") and not is_valid("0.10.1") and not is_valid("x")


def test_project_version_consistent():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', text, re.M).group(1)
    assert version == __version__ and is_valid(version)
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert f"## [{version}]" in changelog, "manca la voce del CHANGELOG per la versione corrente"


def test_release_notes_parser():
    sys.path.insert(0, str(ROOT / "scripts"))
    from release_notes import parse_changelog
    text = "# C\n\n## [0.1.1] - d\n\n- b\n\n## [0.1.0] - d\n\nCommit: abc1234\n\n- a\n"
    r = parse_changelog(text)
    assert [x["version"] for x in r] == ["0.1.1", "0.1.0"]
    assert r[0]["commit"] is None and r[0]["notes"] == "- b"
    assert r[1]["commit"] == "abc1234" and r[1]["notes"] == "- a"
