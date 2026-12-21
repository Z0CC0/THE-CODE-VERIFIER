import os
import subprocess
import sys

import pytest

from tcv.cli import main
from tcv.hooks import MARKER


def _git_repo(path):
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    return path


def test_install_and_uninstall(project):
    _git_repo(project)
    assert main(["hook", "install", str(project), "--fail-on", "medium"]) == 0
    hook = project / ".git" / "hooks" / "pre-commit"
    text = hook.read_text(encoding="utf-8")
    assert MARKER in text and "--fail-on medium" in text and sys.executable.replace("\\", "/") in text
    if os.name != "nt":
        assert os.access(hook, os.X_OK)
    assert main(["hook", "uninstall", str(project)]) == 0 and not hook.exists()


def test_refuses_foreign_hook(project):
    _git_repo(project)
    hook = project / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
    assert main(["hook", "install", str(project)]) == 2
    assert main(["hook", "install", str(project), "--force"]) == 0


def test_not_a_repo(tmp_path):
    assert main(["hook", "install", str(tmp_path)]) == 2


@pytest.mark.skipif(os.name == "nt", reason="esecuzione dello script sh")
def test_hook_blocks_commit(project):
    _git_repo(project)
    subprocess.run(["git", "-C", str(project), "config", "user.email", "t@t"], check=True)
    subprocess.run(["git", "-C", str(project), "config", "user.name", "t"], check=True)
    assert main(["hook", "install", str(project), "--fail-on", "low"]) == 0
    subprocess.run(["git", "-C", str(project), "add", "-A"], check=True)
    # requirements.txt has an unpinned package -> supply-chain low -> blocked
    res = subprocess.run(["git", "-C", str(project), "commit", "-qm", "x"], capture_output=True, text=True)
    assert res.returncode != 0 and "bloccato" in (res.stdout + res.stderr)
