import sys

from tcv import setup
from tcv.models import ToolState


def _fake_env(monkeypatch, os_name, present_managers, missing, downloads=False):
    monkeypatch.setattr(setup, "current_os", lambda: os_name)
    monkeypatch.setattr(setup.download, "system", lambda: (os_name, "x64"))
    if not downloads:
        monkeypatch.setattr(setup.download, "available", lambda tool: False)
    monkeypatch.setattr(setup, "which", lambda name: f"/bin/{name}" if name in present_managers else None)
    from tcv.tools.base import Tool
    monkeypatch.setattr(Tool, "availability", lambda self: (ToolState.MISSING, "hint")
                        if self.name in missing else (ToolState.OK, ""))


def test_plan_windows_uses_pip_then_winget(monkeypatch):
    _fake_env(monkeypatch, "windows", {"winget"}, {"bandit", "gitleaks", "hadolint", "pysa", "opengrep"})
    steps = {s.tool: s for s in setup.plan()}
    assert steps["bandit"].manager == "pip" and steps["bandit"].command[0] == sys.executable
    assert steps["gitleaks"].manager == "winget" and "Gitleaks.Gitleaks" in steps["gitleaks"].command
    assert steps["hadolint"].package == "hadolint.hadolint" and not steps["opengrep"].automatic
    assert "pysa" not in steps  # not supported on Windows


def test_plan_prefers_download_without_admin(monkeypatch):
    _fake_env(monkeypatch, "windows", {"winget"}, {"gitleaks", "opengrep", "cppcheck", "bandit"}, downloads=True)
    steps = {s.tool: s for s in setup.plan()}
    assert steps["gitleaks"].manager == "scarica" and steps["gitleaks"].package == "github.com/gitleaks/gitleaks"
    assert steps["opengrep"].automatic and steps["opengrep"].command == ["scarica", "opengrep"]
    assert steps["cppcheck"].manager == "winget" and steps["bandit"].manager == "pip"


def test_execute_download_step(monkeypatch):
    _fake_env(monkeypatch, "linux", set(), {"trivy"}, downloads=True)
    monkeypatch.setattr(setup.download, "install", lambda tool: {"versione": "v1", "percorso": f"/t/{tool}"})
    assert setup.execute(setup.plan(), assume_yes=True)["trivy"] == "scaricato v1 (impronta controllata) in /t/trivy"

    def broken(tool):
        raise setup.download.DownloadError("rete: no")
    monkeypatch.setattr(setup.download, "install", broken)
    assert setup.execute(setup.plan(), assume_yes=True)["trivy"] == "errore: rete: no"


def test_plan_macos_without_brew_falls_back_to_manual(monkeypatch):
    _fake_env(monkeypatch, "macos", set(), {"trivy", "ruff"})
    steps = {s.tool: s for s in setup.plan()}
    assert not steps["trivy"].automatic and steps["ruff"].manager == "pip"


def test_plan_only(monkeypatch):
    _fake_env(monkeypatch, "macos", {"brew"}, {"trivy", "ruff"})
    assert [s.tool for s in setup.plan(["trivy"])] == ["trivy"]


def test_execute_dry_run_and_yes(monkeypatch):
    _fake_env(monkeypatch, "macos", {"brew"}, {"trivy", "opengrep"})
    steps = setup.plan()
    dry = setup.execute(steps, dry_run=True)
    assert dry["trivy"].startswith("da eseguire") and dry["opengrep"] == "manuale"
    calls = []
    res = setup.execute(steps, assume_yes=True, runner=lambda cmd: calls.append(cmd) or 0)
    assert res["trivy"] == "installato" and calls == [["/bin/brew", "install", "trivy"]]
    res = setup.execute(steps, assume_yes=True, runner=lambda cmd: 3)
    assert res["trivy"] == "errore (codice 3)"


def test_execute_asks_and_respects_no(monkeypatch):
    _fake_env(monkeypatch, "macos", {"brew"}, {"trivy"})
    monkeypatch.setattr("builtins.input", lambda _: "n")
    assert setup.execute(setup.plan(), runner=lambda cmd: 0)["trivy"] == "saltato"
