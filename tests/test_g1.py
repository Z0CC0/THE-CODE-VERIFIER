"""Gruppo 1: cartella di TCV, cache predefinita, verifiche incrementali, capa una volta per file, impronte."""

import json
import subprocess
from pathlib import Path

import pytest

from tcv import download, luoghi, progetti


def test_tcv_home_moves_everything(tmp_path, monkeypatch):
    for v in ("TCV_TOOLS_DIR", "TCV_PROGETTI_DIR", "TCV_CACHE_DIR"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("TCV_HOME", str(tmp_path / "casa"))
    assert luoghi.strumenti() == tmp_path / "casa" / "strumenti" == download.tools_dir()
    assert luoghi.progetti() == tmp_path / "casa" / "progetti" == progetti.cartella()
    assert luoghi.cache() == tmp_path / "casa" / "cache"
    monkeypatch.setenv("TCV_TOOLS_DIR", str(tmp_path / "altro"))
    assert download.tools_dir() == tmp_path / "altro"


def test_cache_is_on_by_default_and_hook_uses_bundled_rules(monkeypatch, tmp_path):
    import os
    from tcv import engine, hooks
    from tcv.config import Config, apply_env
    from types import SimpleNamespace
    assert Config().cache_enabled
    cfg = Config()
    apply_env(cfg, {"TCV_REGOLE_INCLUSE": "1"})
    assert len(cfg.semgrep_config) == 1 and cfg.bundled_rules is False
    # 1.1.2: lo script lancia `tcv hook run`, che mette TCV_REGOLE_INCLUSE=1 durante la verifica e poi lo toglie
    assert "-m tcv hook run --fail-on high" in hooks.hook_script("high", "bandit")
    visto = {}

    def finto_scan(root, **kw):
        visto["regole"] = os.environ.get("TCV_REGOLE_INCLUSE")
        return SimpleNamespace(failed_tools=lambda: [])
    monkeypatch.delenv("TCV_REGOLE_INCLUSE", raising=False)
    monkeypatch.setattr(engine, "scan", finto_scan)
    monkeypatch.setattr(engine, "gate_failures", lambda r, soglia, only_new: [])
    assert hooks.esegui(tmp_path, "high", stampa=lambda *a, **k: None) == 0
    assert visto["regole"] == "1" and "TCV_REGOLE_INCLUSE" not in os.environ


@pytest.mark.skipif(not __import__("shutil").which("git"), reason="serve git")
def test_unchanged_project_is_not_verified_again(tmp_path):
    from tcv import __version__
    g = ["git", "-c", "user.name=t", "-c", "user.email=t@t"]
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run([*g, "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run([*g, "add", "-A"], cwd=tmp_path, check=True)
    subprocess.run([*g, "commit", "-q", "-m", "x"], cwd=tmp_path, check=True)
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=tmp_path, capture_output=True,
                            text=True).stdout.strip()
    from datetime import datetime, timezone
    adesso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    (tmp_path / "tcv-report").mkdir()
    (tmp_path / "tcv-report" / "report.json").write_text(json.dumps({"version": __version__}), encoding="utf-8")
    (tmp_path / ".tcv-history.jsonl").write_text(json.dumps({"date": adesso, "tcv_version": __version__,
                                                             "commit": commit}) + "\n", encoding="utf-8")
    assert progetti.invariato(tmp_path).startswith("invariato dal")
    (tmp_path / "a.py").write_text("x = 2\n", encoding="utf-8")  # una modifica non salvata in git
    assert progetti.invariato(tmp_path) is None


def test_capa_result_is_remembered_per_file(tmp_path, monkeypatch):
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.runner import ProcResult
    from tcv.tools import capa
    from tests.test_binari import CAPA_JSON, pe
    (tmp_path / "x.dll").write_bytes(pe({"kernel32.dll": ["Sleep"]}, dll=True))
    chiamate = []

    def finto(cmd, **kw):
        chiamate.append(cmd)
        if "--version" in cmd:
            return ProcResult(0, "capa 10.0.0", "", False)
        return ProcResult(0, json.dumps(CAPA_JSON), "", False)
    monkeypatch.setattr(capa, "run", finto)
    for _ in range(2):
        findings, _d = capa.Capa().scan("capa", build_context(tmp_path), Config(), tmp_path)
        assert {f.rule_id for f in findings} == {"capa-iniezione", "capa-tasti", "capa-anti-debug"}
    assert sum(1 for c in chiamate if "-j" in c) == 1  # la seconda volta dalla memoria


def test_integrity_and_updates(monkeypatch, tmp_path):
    from tests.test_download import FintoGitHub, _zip
    monkeypatch.setattr(download, "system", lambda: ("windows", "x64"))
    FintoGitHub(monkeypatch, "gitleaks", "gitleaks_9.9.9_windows_x64.zip", _zip({"gitleaks.exe": b"MZ"}))
    info = download.install("gitleaks")
    assert len(info["impronta_eseguibile"]) == 64
    assert download.verifica_integrita() == {"gitleaks": "integro"}
    Path(info["percorso"]).write_bytes(b"MZ altro")
    assert download.verifica_integrita() == {"gitleaks": "alterato"}
    assert download.aggiornamenti() == {}  # stessa versione e impronta registrata
