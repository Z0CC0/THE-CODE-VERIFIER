"""Gruppo 13, parte C: gestione dei risultati e sicurezza di TCV stesso.

Variabili segrete tolte agli strumenti lanciati, report ripuliti dai segreti e dai percorsi assoluti, eta' dei
risultati e scadenze per gravita' (SLA), problemi tornati, scadenze vicine, gravita' cambiata per regola,
configurazione di base comune, pull request non fidate, esposizione dei segreti nella storia Git, SARIF piu'
ricco, prova delle API dallo schema OpenAPI. Niente rete e niente programmi veri: le uscite si fingono.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from datetime import date, timedelta
from pathlib import Path

import pytest

from tcv import runner
from tcv.models import Category, Finding, Severity

TOKEN_GH = "ghp_" + "Zq8xK2mN4pR7sT1vW3yB5dF6hJ9kL0aC2eG4"


# ---------------------------------------------------------------- 1. variabili segrete
@pytest.mark.parametrize("nome", ["GITHUB_TOKEN", "GH_TOKEN", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY",
                                  "AWS_REGION", "DATABASE_URL", "DB_PASSWORD", "SMTP_PASS", "STRIPE_KEY", "PAT",
                                  "GITHUB_PAT", "SENTRY_DSN", "NPM_CONFIG__AUTH", "SLACK_WEBHOOK_URL",
                                  "CLAUDE_CODE_OAUTH_TOKEN", "MY_SECRETS", "OTEL_EXPORTER_OTLP_HEADERS"])
def test_nomi_da_segreto(nome):
    assert runner.nome_da_segreto(nome)


@pytest.mark.parametrize("nome", ["PATH", "HOME", "PWD", "OLDPWD", "TEMP", "HTTP_PROXY", "https_proxy",
                                  "SSH_AUTH_SOCK", "GIT_ASKPASS", "TOKENIZERS_PARALLELISM", "PUBLIC_KEY_FILE",
                                  "PYTHONIOENCODING", "KEYBOARD_LAYOUT"])
def test_nomi_normali(nome):
    assert not runner.nome_da_segreto(nome)


def test_valore_con_password_o_token():
    assert runner.valore_da_segreto("postgres://utente:Sup3rS3gret0@db.locale/app")
    assert runner.valore_da_segreto(TOKEN_GH)
    assert not runner.valore_da_segreto(r"C:\Users\x\AppData")


def test_ambiente_pulito_e_segreti_chiesti(monkeypatch):
    base = {"PATH": "/bin", "GITHUB_TOKEN": "x", "ANTHROPIC_API_KEY": "y", "COLLEGA": "redis://:Pw9x8y7z@h:6379",
            "HTTP_PROXY": "http://u:Pw9x8y7z@proxy:8080", "VARIA": TOKEN_GH, "NORMALE": "1"}
    env = runner.ambiente_pulito(base=base)
    assert set(env) == {"PATH", "HTTP_PROXY", "NORMALE"}
    assert runner.ambiente_pulito(("GITHUB_TOKEN",), base=base)["GITHUB_TOKEN"] == "x"
    runner.imposta_passa(["ANTHROPIC_API_KEY"])
    try:
        assert "ANTHROPIC_API_KEY" in runner.ambiente_pulito(base=base)
    finally:
        runner.imposta_passa([])


def _stampa_ambiente() -> list[str]:
    return [sys.executable, "-c", "import os, json; print(json.dumps(sorted(os.environ)))"]


def test_run_toglie_i_segreti_al_programma(monkeypatch):
    monkeypatch.setenv("TCV_PROVA_TOKEN", "segreto-di-prova")
    monkeypatch.setenv("TCV_PROVA_NORMALE", "1")
    visti = json.loads(runner.run(_stampa_ambiente()).stdout)
    assert "TCV_PROVA_NORMALE" in visti and "TCV_PROVA_TOKEN" not in visti
    visti = json.loads(runner.run(_stampa_ambiente(), segreti=["TCV_PROVA_TOKEN"]).stdout)
    assert "TCV_PROVA_TOKEN" in visti
    # cio' che si passa esplicitamente con env vale sempre
    visti = json.loads(runner.run(_stampa_ambiente(), env={"X_API_KEY": "1"}).stdout)
    assert "X_API_KEY" in visti


def test_config_ambiente_passa_e_untrusted(tmp_path):
    from tcv.config import load_config
    (tmp_path / ".tcv.toml").write_text('[ambiente]\npassa = ["DATABASE_URL"]\n', encoding="utf-8")
    assert load_config(tmp_path, env={}).ambiente_passa == ["DATABASE_URL"]
    cfg = load_config(tmp_path, untrusted=True, env={})
    assert cfg.ambiente_passa == []
    (tmp_path / ".tcv.toml").write_text('[ambiente]\npassa = ["NON VALIDO"]\n', encoding="utf-8")
    with pytest.raises(ValueError, match="variabile"):
        load_config(tmp_path, env={})


def test_zizmor_riceve_il_token_solo_se_serve(monkeypatch, tmp_path):
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.tools import zizmor
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("on: push\njobs: {}\n", encoding="utf-8")
    visto = {}

    def finto(cmd, cwd=None, timeout=900, env=None, segreti=()):
        visto["segreti"], visto["cmd"] = tuple(segreti), cmd
        return runner.ProcResult(0, "[]", "")
    monkeypatch.setattr(zizmor, "run", finto)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    zizmor.Zizmor().scan("zizmor", build_context(tmp_path), Config(), tmp_path)
    assert visto["segreti"] == () and "--offline" in visto["cmd"]
    monkeypatch.setenv("GH_TOKEN", "x")
    zizmor.Zizmor().scan("zizmor", build_context(tmp_path), Config(), tmp_path)
    assert visto["segreti"] == runner.GITHUB


# ---------------------------------------------------------------- 2. report ripuliti
def test_maschera():
    from tcv.tools.secrets import maschera
    assert maschera(f'auth = "token {TOKEN_GH}"') == 'auth = "token ghp_***"'
    assert maschera('url = "postgres://admin:Sup3rS3gret0@db.it/x"') == 'url = "postgres://admin:***@db.it/x"'
    assert maschera('password = "aK9mQ2vX7pL4zR8w"') == 'password = "***"'
    assert maschera("API_KEY=aK9mQ2vX7pL4zR8wT5yU", True) == "API_KEY=***"
    assert maschera("API_KEY=aK9mQ2vX7pL4zR8wT5yU") == "API_KEY=aK9mQ2vX7pL4zR8wT5yU"  # solo nei file .env
    assert maschera("x = calcola(1, 2)  # password") == "x = calcola(1, 2)  # password"
    assert maschera("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7") == "***"
    assert maschera('key = "AKIAIOSFODNN7EXAMPLE"') == 'key = "AKIAIOSFODNN7EXAMPLE"'  # esempio dei manuali


def test_estratti_e_messaggi_senza_segreti(tmp_path):
    from tcv.cli import write_outputs
    from tcv.engine import scan
    (tmp_path / "app.py").write_text(textwrap.dedent(f"""\
        import pickle


        def carica(dati):
            token = "{TOKEN_GH}"
            return pickle.loads(dati)
        """), encoding="utf-8")
    result = scan(tmp_path, only=["bandit", "secrets"])
    out = tmp_path / "out"
    write_outputs(result, out, ["json", "html", "sarif", "md", "review"])
    for nome in ("report.json", "report.html", "report.sarif", "report.md", "review.md"):
        assert TOKEN_GH not in (out / nome).read_text(encoding="utf-8"), nome
    pickle = [f for f in result.findings if f.snippet and f.line == 6]
    if pickle:  # bandit installato: l'estratto c'e' e la riga col token e' coperta
        assert any("ghp_***" in str(r[1]) for r in pickle[0].snippet)


def test_ripulisci_messaggi_note_e_percorso():
    from tcv.enrich import ripulisci
    f = Finding("x", "r", f"trovato {TOKEN_GH}", Severity.HIGH, Category.SECURITY, "a.py", 1,
                notes=[f"nota con {TOKEN_GH}"], trace=[["a.py", 1, f"t = '{TOKEN_GH}'"]])
    assert ripulisci([f]) == 3
    assert TOKEN_GH not in json.dumps(f.to_dict())


def test_senza_percorsi(tmp_path):
    from tcv.cli import write_outputs
    from tcv.engine import scan
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    result = scan(tmp_path, only=["secrets"])
    result.senza_percorsi = True
    out = tmp_path / "out"
    write_outputs(result, out, ["json", "sarif"])
    rep = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert rep["root"] == tmp_path.name
    sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
    assert "originalUriBaseIds" not in sarif["runs"][0]
    assert str(tmp_path) not in (out / "report.json").read_text(encoding="utf-8")


def test_esporta_senza_percorsi(tmp_path):
    from tcv.cli import write_outputs
    from tcv.comandi import carica, commit, esegui
    from tcv.engine import scan
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    write_outputs(scan(tmp_path, only=["secrets"]), tmp_path / "tcv-report", ["json"])
    ctx = carica(tmp_path)
    res = esegui(ctx, "risultati.esporta", {"formati": "json,sarif", "senza_percorsi": True})
    commit(ctx)
    assert res["data"]["file"] == ["tcv-report/condividi/report.json", "tcv-report/condividi/report.sarif"]
    assert json.loads((tmp_path / "tcv-report" / "condividi" / "report.json").read_text(encoding="utf-8"))["root"] \
        == tmp_path.name
    # il report del progetto resta com'era (con la cartella)
    assert json.loads((tmp_path / "tcv-report" / "report.json").read_text(encoding="utf-8"))["root"] == str(tmp_path)
