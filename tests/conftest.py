import textwrap
from pathlib import Path

import pytest

from tcv.context import build_context


@pytest.fixture
def project(tmp_path: Path):
    """A small project resembling the false positives seen in real reports."""
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "db.py").write_text(textwrap.dedent("""
        import sqlite3
        import hashlib

        def name(data):
            return hashlib.md5(data).hexdigest()

        def safe(data):
            return hashlib.sha1(data, usedforsecurity=False).hexdigest()
    """), encoding="utf-8")
    (tmp_path / "tests" / "test_db.py").write_text("def test_x():\n    assert 1\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("pandas\nnumpy==1.26.4\n# comment\n-r other.txt\n", encoding="utf-8")
    return tmp_path


@pytest.fixture
def ctx(project):
    return build_context(project)
