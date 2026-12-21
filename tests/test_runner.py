import os
import sys

from tcv import runner


def _script(folder, name):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (name + (".cmd" if sys.platform == "win32" else ""))
    path.write_text("@exit /b 0" if sys.platform == "win32" else "#!/bin/sh\n")
    path.chmod(0o755)
    return path


def test_which_finds_pip_scripts_outside_path(tmp_path, monkeypatch):
    expected = _script(tmp_path / "scripts", "tcv-fake-tool")
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.setattr(runner, "python_script_dirs", lambda: [str(tmp_path / "scripts")])
    found = runner.which("tcv-fake-tool")
    assert found and os.path.samefile(found, expected)
    assert runner.which("tcv-missing-tool") is None


def test_which_prefers_path(tmp_path, monkeypatch):
    on_path = _script(tmp_path / "bin", "tcv-fake-tool")
    _script(tmp_path / "scripts", "tcv-fake-tool")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    monkeypatch.setattr(runner, "python_script_dirs", lambda: [str(tmp_path / "scripts")])
    assert os.path.samefile(runner.which("tcv-fake-tool"), on_path)


def test_python_script_dirs_exist():
    dirs = runner.python_script_dirs()
    assert dirs and all(os.path.isdir(d) for d in dirs)
