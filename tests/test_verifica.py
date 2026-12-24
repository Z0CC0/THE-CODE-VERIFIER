"""`tcv verifica`: installa cio' che manca (se chiesto), analizza, confronta, chiede a Claude (se chiesto)."""

import json

from tcv import verifica
from tcv.cli import main


def test_scan_then_compare_with_previous(project, capsys):
    assert main(["verifica", str(project), "--no-installa"]) == 0
    out = capsys.readouterr().out
    assert "Sicurezza:" in out and "Da guardare per primi" in out
    data = json.loads((project / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    assert data["baseline"] is None and (project / "tcv-report" / "review.md").exists()
    (project / "requirements.txt").write_text("pandas\nnumpy==1.26.4\nflask\n", encoding="utf-8")
    assert main(["verifica", str(project), "--no-installa"]) == 0
    out = capsys.readouterr().out
    assert "Rispetto alla verifica precedente: 1 nuovi" in out
    assert len((project / ".tcv-history.jsonl").read_text(encoding="utf-8").splitlines()) == 2


def test_missing_tools_are_offered_only_if_useful(project, monkeypatch, capsys):
    monkeypatch.setattr(verifica, "utili_mancanti", lambda root, exclude=None: ["bandit", "trivy"])
    chiesti = []

    def installa(nomi, conferma, solo_scaricabili=False):
        chiesti.append((list(nomi), conferma("domanda?")))
        return {"trivy": "scaricato v1 (impronta controllata) in /t/trivy"}

    monkeypatch.setattr(verifica, "installa", installa)
    assert main(["verifica", str(project), "--yes"]) == 0
    out = capsys.readouterr().out
    assert chiesti == [(["bandit", "trivy"], True)]
    assert "trivy: scaricato v1" in out
    assert main(["verifica", str(project), "--no-installa"]) == 0
    assert "Strumenti utili non installati: bandit, trivy (tcv setup --only bandit,trivy)" in capsys.readouterr().out
    assert len(chiesti) == 1


def test_claude_step_applies_verdicts(project, monkeypatch, capsys):
    from tcv import comandi
    from tests.test_autoreview import ClientFinto
    monkeypatch.setattr(comandi, "_CLIENT_AI", ClientFinto())
    # di default Claude giudica solo i risultati critical, high e medium: un eval di un input lo e'
    (project / "src" / "calc.py").write_text("x = input()\nprint(eval(x))\n", encoding="utf-8")
    assert main(["verifica", str(project), "--no-installa", "--claude"]) == 0
    out = capsys.readouterr().out
    assert "Claude: giudicati" in out
    data = json.loads((project / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    assert data["summary"]["reviews_applied"] >= 1


def test_command_for_an_ai(project, capsys):
    from tcv.comandi_cli import main as comandi
    assert comandi(["scansioni.verifica", "--data", str(project)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("verificato ") and "sicurezza=" in out and "da_guardare:" in out
