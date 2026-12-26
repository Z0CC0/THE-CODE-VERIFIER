"""Gruppo 13, parte C: gestione dei risultati e sicurezza di TCV stesso.

Variabili segrete tolte agli strumenti lanciati, report ripuliti dai segreti e dai percorsi assoluti, eta' dei
risultati e scadenze per gravita' (SLA), problemi tornati, scadenze vicine, gravita' cambiata per regola,
configurazione di base comune, pull request non fidate, esposizione dei segreti nella storia Git, SARIF piu'
ricco, prova delle API dallo schema OpenAPI. Niente rete e niente programmi veri: le uscite si fingono.
"""

from __future__ import annotations

import json
import os
import subprocess  # nosec B404 - git nei collaudi, argomenti fissi
import sys
import textwrap
from collections.abc import Callable
from datetime import UTC, timedelta
from pathlib import Path

import pytest

from tcv import runner
from tcv.eta import oggi_locale
from tcv.models import Category, Finding, Severity

TOKEN_GH = "ghp_" + "Zq8xK2mN4pR7sT1vW3yB5dF6hJ9kL0aC2eG4"  # nosec B105 - token finto dei collaudi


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
    assert runner.valore_da_segreto("postgres://utente:Sup3rS3gret0@db.locale/app")  # tcv: ignore[password-in-url,generic-api-key,generic-secret] valori finti del collaudo
    assert runner.valore_da_segreto(TOKEN_GH)
    assert not runner.valore_da_segreto(r"C:\Users\x\AppData")


def test_ambiente_pulito_e_segreti_chiesti(monkeypatch):
    base = {"PATH": "/bin", "GITHUB_TOKEN": "x", "ANTHROPIC_API_KEY": "y",  # nosec B105 - valori finti
            "COLLEGA": "redis://:Pw9x8y7z@h:6379",
            "HTTP_PROXY": "http://u:Pw9x8y7z@proxy:8080", "VARIA": TOKEN_GH, "NORMALE": "1"}  # tcv: ignore[password-in-url,generic-api-key,generic-secret] valori finti del collaudo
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
    assert visto["segreti"] == runner.SEGRETI_GITHUB


# ---------------------------------------------------------------- 2. report ripuliti
def test_maschera():
    from tcv.tools.secrets import maschera
    assert maschera(f'auth = "token {TOKEN_GH}"') == 'auth = "token ghp_***"'  # tcv: ignore[password-in-url,generic-api-key,generic-secret] valori finti del collaudo
    assert maschera('url = "postgres://admin:Sup3rS3gret0@db.it/x"') == 'url = "postgres://admin:***@db.it/x"'  # tcv: ignore[password-in-url,generic-api-key,generic-secret] valori finti del collaudo
    assert maschera('password = "aK9mQ2vX7pL4zR8w"') == 'password = "***"'  # tcv: ignore[password-in-url,generic-api-key,generic-secret] valori finti del collaudo
    chiave = "API_KEY=aK9mQ2vX" + "7pL4zR8wT5yU"  # finta, scritta a pezzi
    assert maschera(chiave, True) == "API_KEY=***"
    assert maschera(chiave) == chiave  # solo nei file .env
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
    if pickle:  # bandit installato: l'estratto c'e' e la riga col token e' coperta (1.1.2: tutta, e' la riga di
        assert any(str(r[1]) == "    token = ***" for r in pickle[0].snippet)  # un risultato di tipo segreto)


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


# ---------------------------------------------------------------- 3-4. eta', SLA, problemi tornati
def _f(fp: str, sev=Severity.HIGH, cat=Category.SECURITY, tool="bandit", path="a.py") -> Finding:
    f = Finding(tool, "B1", "m", sev, cat, path, 1)
    f.fingerprint = fp
    return f


def test_eta_prima_vista_sparito_tornato():
    from tcv import eta
    a, b = _f("aaa"), _f("bbb")
    imp, tornati = eta.aggiorna([a, b], None, "2026-12-01", {"bandit"})
    assert a.prima_vista == "2026-12-01" and tornati == 0
    # il 10: b sparisce
    a2 = _f("aaa")
    imp, _ = eta.aggiorna([a2], {"impronte": imp}, "2026-12-10", {"bandit"})
    assert a2.prima_vista == "2026-12-01" and imp["bbb"]["sparito"] == "2026-12-10"
    # il 20: b torna (col confronto e' «tornato», prima_vista e' il giorno del ritorno)
    a3, b3 = _f("aaa"), _f("bbb")
    b3.baseline = "new"
    imp, tornati = eta.aggiorna([a3, b3], {"impronte": imp}, "2026-12-20", {"bandit"}, confronto=True)
    assert tornati == 1 and b3.baseline == "tornato" and b3.prima_vista == "2026-12-20"
    assert any("Tornato" in n for n in b3.notes) and imp["bbb"]["sparito"] is None


def test_eta_strumento_non_eseguito_o_file_fuori_non_spariscono():
    from tcv import eta
    imp, _ = eta.aggiorna([_f("aaa"), _f("ccc", path="b.py")], None, "2026-12-01", {"bandit"})
    imp2, _ = eta.aggiorna([], {"impronte": imp}, "2026-12-02", set())  # bandit fallito
    assert imp2["aaa"]["sparito"] is None
    imp3, _ = eta.aggiorna([], {"impronte": imp}, "2026-12-02", {"bandit"}, cambiati={"b.py"})
    assert imp3["aaa"]["sparito"] is None and imp3["ccc"]["sparito"] == "2026-12-02"


def test_eta_da_report_vecchio_senza_impronte():
    from tcv import eta
    vecchio = {"started": "2026-11-05T10:00:00+00:00", "findings": [{"fingerprint": "aaa", "severity": "high",
                                                                      "category": "security", "tool": "bandit"}]}
    a = _f("aaa")
    eta.aggiorna([a], vecchio, "2026-12-01", {"bandit"})
    assert a.prima_vista == "2026-11-05"


def test_eta_impronte_sparite_da_troppo_si_dimenticano():
    from tcv import eta
    imp = {"vecchia": {"prima": "2024-01-01", "sparito": "2024-02-01", "strumento": "bandit"}}
    nuove, _ = eta.aggiorna([], {"impronte": imp}, "2026-12-01", {"bandit"})
    assert "vecchia" not in nuove


def test_sla_scadenze_e_frasi():
    from tcv import eta
    f = _f("aaa", Severity.CRITICAL)
    f.prima_vista = "2026-12-01"
    q = _f("qqq", Severity.HIGH, Category.QUALITY)
    q.prima_vista = "2026-12-01"
    t = _f("ttt", Severity.HIGH)
    t.prima_vista, t.in_test = "2026-12-01", True
    eta.assegna_sla([f, q, t], {"critical": 7, "high": 30})
    assert f.scade_sla == "2026-12-08" and q.scade_sla is None and t.scade_sla is None
    assert eta.frase_sla("2026-12-08", "2026-12-10") == "fuori SLA da 2 giorni (scadeva il 08/12/2026)"
    assert eta.frase_sla("2026-12-08", "2026-12-08").startswith("scade oggi")
    assert eta.frase_sla("2026-12-08", "2026-12-07").startswith("scade il 08/12/2026 (tra 1 giorno)")
    assert eta.fuori_sla([f], "2026-12-09") == [f]
    eta.assegna_sla([f], None)
    assert f.scade_sla is None


def test_config_sla(tmp_path):
    from tcv.config import load_config
    assert load_config(tmp_path, env={}).sla_giorni == {"critical": 7, "high": 30, "medium": 90, "low": 180}
    (tmp_path / ".tcv.toml").write_text("[sla]\nhigh = 14\nlow = 0\n[gate]\nfail_on_sla = true\n", encoding="utf-8")
    cfg = load_config(tmp_path, env={})
    assert cfg.sla_giorni == {"critical": 7, "high": 14, "medium": 90} and cfg.gate_fail_on_sla
    assert not [w for w in cfg.warnings if "sconosciut" in w]


def _progetto_con_segreto(root: Path, con: bool = True) -> None:
    riga = f'token = "{TOKEN_GH}"\n' if con else "token = None\n"
    (root / "conf.py").write_text("import os\n" + riga, encoding="utf-8")


def _scansiona(root: Path, confronto: bool = True):
    from tcv.cli import write_outputs
    from tcv.engine import scan
    base = root / "tcv-report" / "report.json"
    result = scan(root, only=["secrets"], baseline_path=base if confronto and base.is_file() else None)
    write_outputs(result, root / "tcv-report", ["json"])
    return result


def test_scansioni_successive_tornato_e_prima_vista(tmp_path):
    _progetto_con_segreto(tmp_path)
    r1 = _scansiona(tmp_path)
    segreto = next(f for f in r1.findings if f.rule_id == "github-token")
    assert segreto.prima_vista and segreto.scade_sla  # high: 30 giorni
    _progetto_con_segreto(tmp_path, con=False)
    r2 = _scansiona(tmp_path)
    assert r2.impronte[segreto.fingerprint]["sparito"]
    _progetto_con_segreto(tmp_path)
    r3 = _scansiona(tmp_path)
    tornato = next(f for f in r3.findings if f.fingerprint == segreto.fingerprint)
    assert tornato.baseline == "tornato" and r3.baseline.returned == 1 and r3.baseline.new == 0
    rep = json.loads((tmp_path / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    assert rep["baseline"]["returned"] == 1 and rep["sla"]["con_scadenza"] >= 1
    from tcv.engine import gate_failures
    assert gate_failures(r3, "high", only_new=True)  # un problema tornato fa fallire come un nuovo


def test_gate_fail_on_sla(tmp_path, capsys):
    from tcv.cli import main
    _progetto_con_segreto(tmp_path)
    _scansiona(tmp_path)
    rep_path = tmp_path / "tcv-report" / "report.json"
    rep = json.loads(rep_path.read_text(encoding="utf-8"))
    lontano = (oggi_locale() - timedelta(days=100)).isoformat()
    assert rep["impronte"] == {}  # le impronte dei risultati non si ripetono: c'e' prima_vista
    for f in rep["findings"]:
        f["prima_vista"] = lontano
    rep_path.write_text(json.dumps(rep), encoding="utf-8")
    codice = main(["scan", str(tmp_path), "--only", "secrets", "--no-history", "--quiet", "--fail-on-sla",
                   "--out", str(tmp_path / "out")])
    assert codice == 1 and "oltre la scadenza" in capsys.readouterr().out
    rep2 = json.loads((tmp_path / "out" / "report.json").read_text(encoding="utf-8"))
    assert any(f.get("prima_vista") == lontano for f in rep2["findings"])
    html = (tmp_path / "out" / "report.html").read_text(encoding="utf-8")
    assert "fuori SLA da" in html


# ---------------------------------------------------------------- 5. scadenze vicine
def test_scadenze_vicine_nel_report(tmp_path):
    from tcv.engine import scan
    tra5 = (oggi_locale() + timedelta(days=5)).isoformat()
    tra30 = (oggi_locale() + timedelta(days=30)).isoformat()
    (tmp_path / "conf.py").write_text(f'token = "{TOKEN_GH}"  # tcv: ignore[github-token] chiave finta (fino al {tra5})\n',
                                      encoding="utf-8")
    (tmp_path / ".tcv.toml").write_text(
        f'[[suppress]]\nrule = "x1"\nreason = "presto"\nscade = "{tra5}"\n'
        f'[[suppress]]\nrule = "x2"\nreason = "tardi"\nscade = "{tra30}"\n', encoding="utf-8")
    result = scan(tmp_path, only=["secrets"])
    cose = {(v["cosa"], v.get("regola")) for v in result.in_scadenza}
    assert ("soppressione", "x1") in cose and ("soppressione", "x2") not in cose
    assert ("commento", "secrets/github-token") in cose
    assert all(v["giorni"] == 5 for v in result.in_scadenza)


def test_verdetto_con_scadenza(tmp_path):
    from tcv.review import apply_reviews, validate_verdicts
    with pytest.raises(ValueError, match="scade"):
        validate_verdicts({"reviews": [{"fingerprint": "a", "verdict": "confirmed", "reason": "x", "scade": "domani"}]})
    v = validate_verdicts({"reviews": [{"fingerprint": "aaa", "verdict": "false_positive", "reason": "x",
                                        "scade": "2020-01-01"}]})
    f = _f("aaa")
    assert apply_reviews([f], {"aaa": v[0]}, tmp_path) == 0
    assert f.status.value == "active" and any("torna da rivedere" in n for n in f.notes)


# ---------------------------------------------------------------- 6. gravita' per regola
def test_severita_per_regola(tmp_path):
    from tcv.config import load_config
    from tcv.engine import scan
    _progetto_con_segreto(tmp_path)
    (tmp_path / ".tcv.toml").write_text('[severita]\n"secrets/github-token" = "low"\n"github-token" = "info"\n',
                                        encoding="utf-8")
    f = next(x for x in scan(tmp_path, only=["secrets"]).findings if x.rule_id == "github-token")
    assert f.severity is Severity.LOW and f.original_severity is Severity.HIGH  # vince strumento/regola
    assert any('[severita] "secrets/github-token"' in n for n in f.notes)
    (tmp_path / ".tcv.toml").write_text('[severita]\n"x" = "molto"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="severita"):
        load_config(tmp_path, env={})


def test_severita_equivalenze_bandit_ruff():
    from tcv.enrich import applica_severita
    f = Finding("bandit", "B608", "m", Severity.MEDIUM, Category.SECURITY, "a.py", 1)
    assert applica_severita([f], {"S608": "high"}) == 1 and f.severity is Severity.HIGH
    g = Finding("ruff", "E501", "m", Severity.LOW, Category.QUALITY, "a.py", 1)
    assert applica_severita([g], {"ruff/*": "info"}) == 1 and g.severity is Severity.INFO


# ---------------------------------------------------------------- 7. configurazione di base
def test_extends_percorso_e_base_di_tcv(tmp_path, monkeypatch):
    from tcv.config import cartella_basi, load_config
    comune = tmp_path / "comune.tcv.toml"
    comune.write_text('[scan]\nexclude = ["vendor/"]\n[gate]\nfail_on = "high"\n'
                      '[[suppress]]\nrule = "A"\nreason = "base"\n', encoding="utf-8")
    prog = tmp_path / "prog"
    prog.mkdir()
    (prog / ".tcv.toml").write_text('extends = "../comune.tcv.toml"\n[gate]\nonly_new = true\n'
                                    '[[suppress]]\nrule = "B"\nreason = "progetto"\n', encoding="utf-8")
    cfg = load_config(prog, env={})
    assert cfg.exclude == ["vendor/"] and cfg.gate_fail_on == "high" and cfg.gate_only_new
    assert [s.rule for s in cfg.suppressions] == ["A", "B"] and len(cfg.basi) == 2
    cartella_basi().mkdir(parents=True, exist_ok=True)
    (cartella_basi() / "azienda.tcv.toml").write_text('[complexity]\nthreshold = 9\n', encoding="utf-8")
    (prog / ".tcv.toml").write_text('extends = "tcv:azienda"\n', encoding="utf-8")
    assert load_config(prog, env={}).complexity_threshold == 9


def test_extends_errori(tmp_path):
    from tcv.config import load_config
    (tmp_path / ".tcv.toml").write_text('extends = "a.toml"\n', encoding="utf-8")
    (tmp_path / "a.toml").write_text('extends = ".tcv.toml"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="giro"):
        load_config(tmp_path, env={})
    (tmp_path / ".tcv.toml").write_text('extends = "manca.toml"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="non trovato"):
        load_config(tmp_path, env={})
    (tmp_path / ".tcv.toml").write_text('extends = "tcv:../x"\n', encoding="utf-8")
    with pytest.raises(ValueError, match="tcv:"):
        load_config(tmp_path, env={})


# ---------------------------------------------------------------- 8. progetti non fidati
def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True,  # nosec B603 B607 - git dei collaudi
                          check=True).stdout


def _repo(root: Path) -> None:
    _git(root, "init", "-q", "-b", "main")
    _git(root, "config", "user.email", "prova@example.invalid")
    _git(root, "config", "user.name", "prova")
    _git(root, "config", "commit.gpgsign", "false")


def test_untrusted_config_del_repository_non_usata(tmp_path):
    from tcv.config import load_config
    _repo(tmp_path)
    (tmp_path / ".tcv.toml").write_text('[scan]\nexclude = ["src/"]\n', encoding="utf-8")
    assert load_config(tmp_path, untrusted=True, env={}).exclude == ["src/"]  # non nel repository: scritto qui
    _git(tmp_path, "add", ".tcv.toml")
    _git(tmp_path, "commit", "-qm", "base")
    cfg = load_config(tmp_path, untrusted=True, env={})
    assert cfg.exclude == [] and any("non usato" in w for w in cfg.warnings)
    assert load_config(tmp_path, env={}).exclude == ["src/"]  # fidato: come prima


def test_untrusted_pull_request_non_nasconde_i_suoi_problemi(tmp_path):
    from tcv.engine import scan
    _repo(tmp_path)
    (tmp_path / "vecchio.py").write_text(f'k = "{TOKEN_GH}"  # tcv: ignore[github-token] chiave di prova\n',
                                         encoding="utf-8")
    (tmp_path / ".tcv.toml").write_text('[gate]\nfail_on = "high"\n', encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    _git(tmp_path, "checkout", "-qb", "pr")
    # la pull request: un segreto nuovo, nascosto con un commento, una soppressione e un verdetto
    altro = "ghp_" + "Yq9wL3nM5pS8tU2vX4zA6cE7gH0jK1bD3fF5"
    (tmp_path / "nuovo.py").write_text(f'k = "{altro}"  # tcv: ignore[github-token] niente da vedere\n',
                                       encoding="utf-8")
    (tmp_path / ".tcv.toml").write_text('[gate]\nfail_on = "critical"\n[[suppress]]\nrule = "github-token"\n'
                                        'path = "nuovo.py"\nreason = "fidati"\n', encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "pr")
    fidato = scan(tmp_path, only=["secrets"])
    assert not [f for f in fidato.active if f.rule_id == "github-token"]
    result = scan(tmp_path, only=["secrets"], untrusted=True, config_base="main")
    attivi = {f.path for f in result.active if f.rule_id == "github-token"}
    assert attivi == {"nuovo.py"}  # il commento vecchio (gia' nel ramo main) vale ancora
    assert result.config.gate_fail_on == "high" and not result.config.suppressions
    # senza riferimento: nessun commento vale
    senza = scan(tmp_path, only=["secrets"], untrusted=True)
    assert {f.path for f in senza.active if f.rule_id == "github-token"} == {"nuovo.py", "vecchio.py"}


def test_untrusted_verdetti_del_repository(tmp_path):
    from tcv.non_fidati import verdetti_fidati
    _repo(tmp_path)
    voce = {"reviews": [{"fingerprint": "aaa", "verdict": "false_positive", "reason": "x"}]}
    (tmp_path / ".tcv-reviews.json").write_text(json.dumps(voce), encoding="utf-8")
    assert "aaa" in verdetti_fidati(tmp_path, None)[0]  # scritto qui
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "v")
    verdetti, perche = verdetti_fidati(tmp_path, None)
    assert verdetti == {} and "non usato" in perche
    assert "aaa" in verdetti_fidati(tmp_path, "main")[0]


def test_require(tmp_path, capsys):
    from tcv.cli import main
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    codice = main(["scan", str(tmp_path), "--only", "secrets", "--require", "gitleaks", "--no-history", "--quiet",
                   "--out", str(tmp_path / "out")])
    assert codice == 3 and "gitleaks: non lanciato" in capsys.readouterr().out
    assert main(["scan", str(tmp_path), "--only", "secrets", "--require", "nonesiste", "--quiet",
                 "--out", str(tmp_path / "out")]) == 2
    assert main(["scan", str(tmp_path), "--only", "secrets", "--require", "secrets", "--no-history", "--quiet",
                 "--out", str(tmp_path / "out")]) == 0


def test_untrusted_strumenti_senza_commenti_di_soppressione(monkeypatch, tmp_path):
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.tools import bandit, ruff
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    visti = []

    def finto(cmd, cwd=None, timeout=900, env=None, segreti=()):
        visti.append(cmd)
        return runner.ProcResult(0, '{"results": []}' if "bandit" in cmd[0] else "[]", "")
    monkeypatch.setattr(bandit, "run", finto)
    monkeypatch.setattr(ruff, "run", finto)
    cfg = Config(untrusted=True)
    bandit.Bandit().scan("bandit", build_context(tmp_path), cfg, tmp_path)
    ruff.Ruff().scan("ruff", build_context(tmp_path), cfg, tmp_path)
    assert "--ignore-nosec" in visti[0] and "--ignore-noqa" in visti[1] and "--isolated" in visti[1]


def test_status_nota_su_cio_che_scade(tmp_path, capsys):
    from tcv.comandi_cli import main as cmd
    tra3 = (oggi_locale() + timedelta(days=3)).isoformat()
    (tmp_path / ".tcv.toml").write_text(f'[[suppress]]\nrule = "B101"\nreason = "assert nei test"\nscade = "{tra3}"\n',
                                        encoding="utf-8")
    assert cmd(["status", "--data", str(tmp_path)]) == 0
    out, err = capsys.readouterr()
    assert len(out.splitlines()) <= 10 and out.splitlines()[-1].startswith("last event:")
    assert "in scadenza entro 10 giorni: 1" in err and "soppressione B101" in err and "tra 3 giorni" in err
    assert cmd(["status", "--json", "--data", str(tmp_path)]) == 0
    out, _ = capsys.readouterr()
    assert list(json.loads(out)) == ["program", "version", "areas", "settings", "skipped", "engine", "last_event"]


def test_verdetti_aggiungi_con_scadenza(tmp_path, capsys):
    from tcv.comandi_cli import main as cmd
    (tmp_path / "tcv-report").mkdir()
    rep = {"schema": 1, "findings": [{"fingerprint": "abcdef1234", "tool": "bandit", "rule_id": "B101",
                                      "path": "a.py", "line": 1, "severity": "low"}]}
    (tmp_path / "tcv-report" / "report.json").write_text(json.dumps(rep), encoding="utf-8")
    assert cmd(["exec", "verdetti.aggiungi", "risultato=abcdef12", "verdetto=false_positive", "motivo=solo test",
                "scade=domani", "--data", str(tmp_path)]) == 1
    assert "scade" in capsys.readouterr().err
    tra2 = (oggi_locale() + timedelta(days=2)).isoformat()
    assert cmd(["exec", "verdetti.aggiungi", "risultato=abcdef12", "verdetto=false_positive", "motivo=solo test",
                f"scade={tra2}", "--data", str(tmp_path)]) == 0
    salvato = json.loads((tmp_path / ".tcv-reviews.json").read_text(encoding="utf-8"))
    assert salvato["reviews"][0]["scade"] == tra2
    capsys.readouterr()
    cmd(["status", "--data", str(tmp_path)])
    assert "verdetto false_positive su abcdef12" in capsys.readouterr().err


# ---------------------------------------------------------------- 3-4. automazione: avviso SLA, settimanale, rapporti
def _con_automazione(monkeypatch, tmp_path):
    from tcv import automazione
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(automazione, "_SCHTASKS", None)
    monkeypatch.setattr(automazione, "_INVIA", None)
    return automazione


def test_avviso_sla_il_giorno_prima(monkeypatch, tmp_path):
    from test_g10 import FP1, FP2, FP3, TOKEN, _f, _progetto, _ricorda, scrivi_report

    from tcv import progetti
    automazione = _con_automazione(monkeypatch, tmp_path)
    oggi = oggi_locale()
    domani = (oggi + timedelta(days=1)).isoformat()
    tra20 = (oggi + timedelta(days=20)).isoformat()
    righe = [_f(FP1, scade_sla=domani, prima_vista="2026-11-25"), _f(FP2, path="altro.py", scade_sla=tra20)]
    p = _progetto(tmp_path, "ATLAS", righe)
    progetti.scrivi_elenco([p])
    # senza Telegram configurato: niente, e nessun invio vero
    assert automazione.dopo_verifica([p])["avviso_sla"]["motivo"] == "notifiche non configurate"
    automazione.scrivi_notifiche({"telegram": {"token": TOKEN, "chat": "1"}})
    inviati: list = []
    automazione._INVIA = _ricorda(inviati)
    esito = automazione.dopo_verifica([p])["avviso_sla"]
    assert esito["inviato"] and esito["problemi"] == 1 and len(inviati) == 1  # i gravi: la prima volta si registrano
    avviso = inviati[0]
    assert "scade domani" in avviso and "src/db.py" in avviso and "altro.py" not in avviso and TOKEN not in avviso
    assert not automazione.dopo_verifica([p])["avviso_sla"]["inviato"]  # una volta sola
    # [sla] avvisa = false nel progetto: niente avviso
    scrivi_report(p, righe + [_f(FP3, path="c.py", scade_sla=domani)])
    rep_path = progetti.dati(p) / "tcv-report" / "report.json"
    rep = json.loads(rep_path.read_text(encoding="utf-8"))
    rep["sla"] = {"avvisa": False}
    rep_path.write_text(json.dumps(rep), encoding="utf-8")
    assert not automazione.dopo_verifica([p])["avviso_sla"]["inviato"]


def test_settimanale_con_tornati_e_tempi_di_correzione(monkeypatch, tmp_path):
    from datetime import datetime

    from test_g10 import FP1, FP2, _f, _progetto, scrivi_report

    from tcv import progetti
    automazione = _con_automazione(monkeypatch, tmp_path)
    p = _progetto(tmp_path, "ATLAS", [_f(FP1)])
    progetti.scrivi_elenco([p])
    righe = automazione.righe_cruscotto([p])
    adesso = datetime.now(UTC)
    vecchia = automazione.istantanea([p], righe, adesso - timedelta(days=8))
    vecchia["progetti"][p["id"]]["problemi"] = {}
    automazione.salva_istantanea(vecchia)
    oggi = automazione.giorno_locale(adesso)
    rep_path = progetti.dati(p) / "tcv-report" / "report.json"
    scrivi_report(p, [_f(FP1, baseline="tornato")])
    rep = json.loads(rep_path.read_text(encoding="utf-8"))
    rep["impronte"] = {
        FP2: {"prima": (oggi - timedelta(days=12)).isoformat(), "sparito": (oggi - timedelta(days=2)).isoformat(),
              "gravita": "high", "categoria": "security", "stato": "active"},
        "z" * 40: {"prima": (oggi - timedelta(days=40)).isoformat(), "sparito": (oggi - timedelta(days=30)).isoformat(),
                   "gravita": "high", "categoria": "security", "stato": "active"}}  # sparito prima: non conta
    rep_path.write_text(json.dumps(rep), encoding="utf-8")
    righe = automazione.righe_cruscotto([p])
    md = automazione.rapporto_settimanale([p], righe, adesso).md()
    assert "tempo medio di correzione" in md and "high 10 giorni (1)" in md
    assert "tornati dopo essere stati corretti: 1" in md and "tornato: high [tornato] src/db.py:2" in md
    c = automazione.cambi_progetto(vecchia["progetti"][p["id"]], automazione.istantanea([p], righe)["progetti"][p["id"]])
    testo = automazione.rapporto_progetto(p, righe[p["id"]], c, None, adesso)
    assert "## Problemi tornati (1)" in testo and "Problemi di sicurezza nuovi" not in testo


def test_cruscotto_fuori_sla_e_tornati(monkeypatch, tmp_path):
    from test_g10 import FP1, _f, _progetto

    from tcv import cruscotto, progetti
    automazione = _con_automazione(monkeypatch, tmp_path)
    p = _progetto(tmp_path, "ATLAS", [_f(FP1, scade_sla="2026-01-01")])
    rep_path = progetti.dati(p) / "tcv-report" / "report.json"
    rep = json.loads(rep_path.read_text(encoding="utf-8"))
    rep["sla"] = {"attivo": True, "fuori": 1, "entro_7_giorni": 0, "avvisa": True}
    rep["in_scadenza"] = [{"cosa": "soppressione", "scade": "2099-01-01", "regola": "B1"}]
    rep["baseline"] = {"new": 0, "returned": 1, "existing": 0, "resolved": 0}
    rep_path.write_text(json.dumps(rep), encoding="utf-8")
    righe = automazione.righe_cruscotto([p])
    assert righe[p["id"]]["fuori_sla"] == 1 and righe[p["id"]]["tornati"] == 1
    html = cruscotto.pagina([p], righe)
    assert "Fuori SLA" in html and "1 problemi di sicurezza fuori SLA" in html and "1 tornati" in html
    assert "scadono entro 10 giorni" in html
    x = {"id": p["id"], "nome": "ATLAS", "nuovo_progetto": False, "sicurezza": [70, 70], "difetti": [90, 90],
         "nuovi": [], "risolti": [], "tornati": [automazione._problema(FP1, ["high", "security", "bandit", "B608",
                                                                              "a.py", 1, "m", None, None, "tornato"])]}
    voce = cruscotto._voce_cambio(x)
    assert "1 tornati" in voce and "<b>tornato</b>" in voce


def test_vista_risultati_con_eta(tmp_path):
    from tcv import leggi
    (tmp_path / "tcv-report").mkdir()
    rep = {"schema": 1, "findings": [{"fingerprint": "abc", "tool": "bandit", "rule_id": "B1", "severity": "high",
                                      "status": "active", "prima_vista": "2026-12-01", "scade_sla": "2026-12-31",
                                      "baseline": "tornato"}]}
    (tmp_path / "tcv-report" / "report.json").write_text(json.dumps(rep), encoding="utf-8")
    leggi.apri(tmp_path)
    r = leggi.sql("select novita, prima_vista, scade_sla from risultati")[0]
    assert r == {"novita": "tornato", "prima_vista": "2026-12-01", "scade_sla": "2026-12-31"}


# ---------------------------------------------------------------- 9. esposizione dei segreti nella storia
def _gitleaks_finto(monkeypatch, righe_per: Callable[[Path], list[dict]], visti: list):
    """gitleaks finto (scrive il rapporto come il vero, senza --redact); git vero."""
    from tcv.tools import gitleaks

    def finto(cmd, cwd=None, timeout=900, env=None, segreti=()):
        if cmd[0] == "gitleaks":
            visti.append(cmd)
            Path(cmd[cmd.index("--report-path") + 1]).write_text(json.dumps(righe_per(Path(cwd))), encoding="utf-8")
            return runner.ProcResult(0, "", "")
        return runner.run(cmd, cwd=cwd, timeout=timeout, env=env, segreti=segreti)
    monkeypatch.setattr(gitleaks, "run", finto)
    monkeypatch.setattr(gitleaks.Gitleaks, "executable", lambda self: "gitleaks")


def _riga_gitleaks(root: Path, file: str, commit_rif: str = "HEAD") -> dict:
    commit = _git(root, "rev-parse", commit_rif).strip()
    data = _git(root, "log", "-1", "--format=%cI", commit).strip()
    return {"RuleID": "github-pat", "Description": "GitHub Personal Access Token", "File": file, "StartLine": 1,
            "Commit": commit, "Date": data, "Secret": TOKEN_GH, "Match": f'k = "{TOKEN_GH}"'}


def test_gitleaks_segreto_solo_locale_poi_inviato_poi_pubblico(tmp_path, monkeypatch):
    from tcv.engine import scan
    from tcv.tools import gitleaks
    prog = tmp_path / "prog"
    prog.mkdir()
    _repo(prog)
    (prog / "conf.py").write_text(f'k = "{TOKEN_GH}"\n', encoding="utf-8")
    _git(prog, "add", ".")
    _git(prog, "commit", "-qm", "chiave")
    (prog / "conf.py").write_text("k = None\n", encoding="utf-8")  # tolto dal codice, resta nella storia
    _git(prog, "commit", "-qam", "via la chiave")
    visti: list = []
    _gitleaks_finto(monkeypatch, lambda root: [_riga_gitleaks(root, "conf.py", "HEAD~1")], visti)
    r = scan(prog, only=["gitleaks"], cache=False)
    f = r.findings[0]
    assert "--redact" not in visti[0] and not any(prog.rglob("gitleaks.json"))
    assert f.severity is Severity.MEDIUM and f.message.endswith("solo in locale, mai inviato a un remoto")
    assert any("riscrivi la storia prima del push" in n for n in f.notes)
    assert any("Non e' piu' nel file" in n for n in f.notes)
    testo = json.dumps(r.to_dict())
    assert TOKEN_GH not in testo and TOKEN_GH[:12] not in testo
    # inviato a un remoto (un repository nudo locale): high, revoca
    remoto = tmp_path / "remoto.git"
    _git(tmp_path, "init", "-q", "--bare", str(remoto))
    _git(prog, "remote", "add", "origin", str(remoto))
    _git(prog, "push", "-q", "origin", "main")
    f = scan(prog, only=["gitleaks"], cache=False).findings[0]
    assert f.severity is Severity.HIGH and "gia' inviato al remoto" in f.message
    assert any("sul remoto: origin/main" in n for n in f.notes) and any("revoca la chiave" in n for n in f.notes)
    assert any("[gitleaks] online" in n for n in f.notes)
    # su GitHub e pubblico (risposta finta di gh, solo con [gitleaks] online)
    _git(prog, "remote", "set-url", "origin", "https://github.com/esempio/prova.git")
    chiesti: list = []
    def pubblico(repo: str) -> str:
        chiesti.append(repo)
        return "public"
    monkeypatch.setattr(gitleaks, "_VISIBILITA", pubblico)
    assert scan(prog, only=["gitleaks"], cache=False).findings[0].severity is Severity.HIGH and not chiesti
    (prog / ".tcv.toml").write_text("[gitleaks]\nonline = true\n", encoding="utf-8")
    f = scan(prog, only=["gitleaks"], cache=False).findings[0]
    assert chiesti == ["esempio/prova"] and f.severity is Severity.CRITICAL
    assert "repository pubblico" in f.message and any("revoca la chiave subito" in n for n in f.notes)
    # mai con --untrusted (il .tcv.toml del progetto non vale, e [gitleaks] online e' spento comunque)
    chiesti.clear()
    scan(prog, only=["gitleaks"], cache=False, untrusted=True, config_base=str(prog / ".tcv.toml"))
    assert chiesti == []


def test_gitleaks_segreto_ancora_nel_codice(tmp_path, monkeypatch):
    from tcv.engine import scan
    _repo(tmp_path)
    (tmp_path / "conf.py").write_text(f'k = "{TOKEN_GH}"\n', encoding="utf-8")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "chiave")
    _gitleaks_finto(monkeypatch, lambda root: [_riga_gitleaks(root, "conf.py")], [])
    f = scan(tmp_path, only=["gitleaks"], cache=False).findings[0]
    assert f.severity is Severity.HIGH and any("Ancora nel codice attuale" in n for n in f.notes)
    assert any("rami locali: main" in n for n in f.notes)


def test_visibilita_mai_vera_nei_collaudi():
    from tcv.tools import gitleaks
    assert gitleaks._VISIBILITA is None and gitleaks.visibilita("esempio/prova") is None


# ---------------------------------------------------------------- 10. SARIF piu' ricco
def test_sarif_con_pagine_e_security_severity(tmp_path):
    from tcv.engine import scan
    from tcv.sarif import to_sarif
    _progetto_con_segreto(tmp_path)
    (tmp_path / "b.py").write_text("x = 1  # TODO: sistemare\n", encoding="utf-8")
    r = scan(tmp_path, only=["secrets"])
    r.findings.append(_f("qqq", Severity.HIGH, Category.QUALITY, tool="ruff"))
    r.findings[-1].rule_id = "E501"
    r.findings.append(_f("ppp", Severity.LOW, Category.SECURITY, tool="secrets"))
    r.findings[-1].rule_id = "github-token"
    regole = {x["id"]: x for x in to_sarif(r)["runs"][0]["tool"]["driver"]["rules"]}
    sec = regole["secrets/github-token"]
    assert sec["properties"]["security-severity"] == "8.0" and "security" in sec["properties"]["tags"]  # la piu' alta
    assert sec["help"]["markdown"].startswith("**") and "**Come correggerlo**" in sec["help"]["markdown"]
    assert "Come correggerlo" in sec["help"]["text"] and sec["helpUri"].endswith("/regole/secrets.pagine.toml")
    assert sec["shortDescription"]["text"] != "secrets: github-token"
    qual = regole["ruff/E501"]
    assert "security-severity" not in qual["properties"] and "security" not in qual["properties"]["tags"]


# ---------------------------------------------------------------- 11. prova delle API con Schemathesis (finta)
JUNIT_API = """<?xml version="1.0" encoding="utf-8"?>
<testsuites errors="0" failures="2" skipped="0" tests="3" time="1.8">
  <testsuite name="schemathesis" errors="0" failures="2" skipped="0" tests="3" time="1.8">
    <testcase name="POST /voci" time="1.6">
      <failure type="failure" message="ST101, ST103">1. Test Case ID: UE7qkG

- ST101 Server error

- ST103 Undocumented status code

    Received: 500
    Documented: 200, 422

Reproduce with:

    curl -X POST -H 'Content-Type: application/json' -d '{"nome": "", "quantita": 0}' http://127.0.0.1:8765/voci</failure>
      <failure type="failure" message="ST103">1. Test Case ID: hNeF0Z

- ST103 Undocumented status code

    Received: 400</failure>
    </testcase>
    <testcase name="GET /salute" time="0.02" />
    <testcase name="GET /conti" time="0.2">
      <failure type="failure" message="ST105">- ST105 API accepts requests without authentication

    Received: 200</failure>
    </testcase>
  </testsuite>
</testsuites>"""


def test_parse_api():
    from tcv import dinamica
    out = dinamica.parse_api(JUNIT_API, "http://127.0.0.1:8765")
    viste = {(f.rule_id, f.message.split(" su ")[1].split(" di ")[0]) for f in out}
    assert viste == {("api-errore-server", "POST /voci"), ("api-difforme-dallo-schema", "POST /voci"),  # il 400
                     ("api-autenticazione-ignorata", "GET /conti")}
    errore = next(f for f in out if f.rule_id == "api-errore-server")
    assert errore.severity is Severity.HIGH and "risposta 500" in errore.message
    assert any(n.startswith("Per riprodurlo: curl -X POST") for n in errore.notes)


def test_scansioni_api_con_uscita_finta(tmp_path, monkeypatch, capsys):
    from tcv import dinamica
    from tcv.comandi_cli import main as cmd
    lanciati: list = []

    def finto(comando, cwd=None, timeout=900, env=None, segreti=()):
        if comando[1:] == ["--version"]:
            return runner.ProcResult(0, "schemathesis, version 4.36.5", "")
        lanciati.append(comando)
        cartella = Path(comando[comando.index("--report-dir") + 1])
        (cartella / "junit-1.xml").write_text(JUNIT_API, encoding="utf-8")
        return runner.ProcResult(1, "Tested: 3\n", "")
    monkeypatch.setattr(dinamica, "run", finto)
    monkeypatch.setattr(dinamica, "schemathesis", lambda: "schemathesis")
    assert cmd(["exec", "scansioni.api", "schema=http://127.0.0.1:8765/openapi.json", "esempi=20",
                "--data", str(tmp_path)]) == 0
    assert lanciati[0][:3] == ["schemathesis", "run", "http://127.0.0.1:8765/openapi.json"]
    assert "--max-examples" in lanciati[0] and lanciati[0][lanciati[0].index("--max-examples") + 1] == "20"
    rep = json.loads((tmp_path / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    assert {f["rule_id"] for f in rep["findings"] if f["tool"] == "api"} >= {"api-errore-server"}
    assert any(t["name"] == "api" for t in rep["tools"])
    capsys.readouterr()
    # un indirizzo che non e' questo computer vuole remoto=true; mai con un progetto non fidato
    assert cmd(["exec", "scansioni.api", "schema=https://api.esempio.it/openapi.json", "--data", str(tmp_path)]) == 1
    assert "remoto" in capsys.readouterr().err
    (tmp_path / ".tcv.toml").write_text("[scan]\nuntrusted = true\n", encoding="utf-8")
    monkeypatch.setenv("TCV_UNTRUSTED", "1")
    assert cmd(["exec", "scansioni.api", "schema=http://127.0.0.1:8765/openapi.json", "--data", str(tmp_path)]) == 1
    assert "non fidato" in capsys.readouterr().err and len(lanciati) == 1
    # mostra: solo il comando
    monkeypatch.delenv("TCV_UNTRUSTED")
    assert cmd(["exec", "scansioni.api", "schema=openapi.yaml", "--data", str(tmp_path), "mostra=true"]) == 1
    assert "file non trovato" in capsys.readouterr().err
    (tmp_path / "openapi.yaml").write_text("openapi: 3.0.0\n", encoding="utf-8")
    assert cmd(["exec", "scansioni.api", "schema=openapi.yaml", "indirizzo=http://127.0.0.1:9", "mostra=true",
                "--data", str(tmp_path)]) == 0
    assert "niente lanciato" in capsys.readouterr().out and len(lanciati) == 1


def test_schemathesis_mai_vero_nei_collaudi():
    from tcv import dinamica
    # nella cartella degli strumenti finta dei collaudi non c'e', e nessun collaudo lo lancia davvero
    assert dinamica.schemathesis() is None or "PYTEST_CURRENT_TEST" in os.environ
