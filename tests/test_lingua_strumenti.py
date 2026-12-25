"""Inglese per gli strumenti (descrizioni, installazione, motivi di salto) e per i messaggi del motore."""

from __future__ import annotations

import json
from datetime import date

from tcv import lingua
from tcv.models import Category, Finding, Severity, ToolState


def _strumento(nome: str):
    from tcv.tools import all_tools
    return next(t for t in all_tools() if t.name == nome)


def test_descrizione_tradotta_e_italiano_invariato():
    bandit = _strumento("bandit")
    assert bandit.description == "SAST per Python (pattern su singole istruzioni)"
    assert type(bandit).description == "SAST per Python (pattern su singole istruzioni)"
    lingua.imposta("en")
    assert bandit.description == "SAST for Python (patterns on single statements)"
    assert type(bandit).description == "SAST per Python (pattern su singole istruzioni)"  # la classe tiene l'italiano


def test_ogni_descrizione_ha_l_inglese():
    from tcv.tools import all_tools
    lingua.imposta("en")
    catalogo = lingua.catalogo("en")
    mancano = [t.name for t in all_tools() if type(t).__dict__.get("description") is not None
               and getattr(type(t), "description") not in catalogo and getattr(type(t), "description")]
    assert not mancano, mancano


def test_suggerimento_di_installazione(monkeypatch):
    from tcv.tools import base
    clippy = _strumento("clippy")
    monkeypatch.setattr(base, "current_os", lambda: "linux")
    assert clippy.install_hint().startswith("installa Rust")
    lingua.imposta("en")
    assert clippy.install_hint().startswith("install Rust from https://rustup.rs")


def test_tools_json_in_inglese(capsys):
    from tcv.cli import main
    assert main(["--lang", "en", "tools", "--json"]) == 0
    righe = {r["name"]: r for r in json.loads(capsys.readouterr().out)}
    assert righe["bandit"]["description"] == "SAST for Python (patterns on single statements)"
    assert main(["tools", "--json"]) == 0
    righe = {r["name"]: r for r in json.loads(capsys.readouterr().out)}
    assert righe["bandit"]["description"] == "SAST per Python (pattern su singole istruzioni)"


def test_motivo_di_salto(tmp_path):
    from tcv.config import Config
    from tcv.context import build_context
    bandit = _strumento("bandit")
    ctx = build_context(tmp_path)
    run = bandit.execute(ctx, Config(), tmp_path)
    assert (run.state, run.detail) == (ToolState.SKIPPED, "nessun file Python")
    lingua.imposta("en")
    run = bandit.execute(ctx, Config(), tmp_path)
    assert run.detail == "no Python files"
    run = bandit.execute(ctx, Config(disable=["bandit"]), tmp_path)
    assert run.detail == "turned off in .tcv.toml"


def test_note_dei_risultati():
    f = Finding(tool="bandit", rule_id="B101", message="m", severity=Severity.HIGH, category=Category.SECURITY,
                path="a.py", line=1)
    f.downgrade("si trova in codice di test, non in produzione")
    assert f.notes[-1] == "Gravita' ridotta: si trova in codice di test, non in produzione"
    lingua.imposta("en")
    from tcv.lingua import tr
    f.downgrade(tr("si trova in codice di test, non in produzione"))
    assert f.notes[-1] == "Severity lowered: it is in test code, not in production"


def test_frase_sla_inglese():
    from tcv.eta import frase_sla
    oggi = date(2026, 1, 10)
    assert frase_sla("2026-01-12", oggi) == "scade il 12/01/2026 (tra 2 giorni)"
    lingua.imposta("en")
    assert frase_sla("2026-01-12", oggi) == "due 2026-01-12 (in 2 days)"
    assert frase_sla("2026-01-09", oggi) == "past SLA by 1 day (was due 2026-01-09)"
    assert frase_sla("2026-01-10", oggi) == "due today (2026-01-10)"


def test_errore_della_dichiarazione_di_un_plugin():
    import pytest
    from tcv.plugin import dichiarazione
    with pytest.raises(ValueError, match="formato deve essere sarif o json"):
        dichiarazione({"nome": "x", "comando": ["a"], "formato": "xml"}, "p.toml")
    lingua.imposta("en")
    with pytest.raises(ValueError, match="formato must be sarif or json"):
        dichiarazione({"nome": "x", "comando": ["a"], "formato": "xml"}, "p.toml")


def test_chiavi_dei_miei_file_tradotte():
    catalogo = lingua.catalogo("en")
    miei = ("tools/", "engine.py", "filters.py", "precisione.py", "controllo.py", "plugin.py")
    mancanti = [k for k, file in lingua.chiavi_del_sorgente().items()
                if k not in catalogo and any(f.startswith(miei) for f in file)]
    assert not mancanti, mancanti[:10]
