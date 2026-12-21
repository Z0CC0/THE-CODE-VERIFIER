"""Strumento `guida`: rispetto del sistema dei comandi, provato su TCV stesso e su un programma che sbaglia."""

import sys
from pathlib import Path

from tcv.config import Config
from tcv.context import build_context
from tcv.tools.guida import Guida, controlla_file, lanciatori

ROOT = Path(__file__).resolve().parents[1]

PROVA_PY = '''import json, sys
a = [x for x in sys.argv[1:] if not x.startswith("--data")]
if a[:1] == ["commands"]:
    print(json.dumps([{"id": "Note.Crea"}]) if "--json" in a else "note.crea fa una nota")
elif a[:1] == ["stato"]:
    print(chr(10).join(["x"] * 12))
else:
    print("errore", file=sys.stderr)
    sys.exit(2)
'''


def _scan(root):
    ctx = build_context(root)
    ok, why = Guida().applicable(ctx)
    assert ok, why
    return Guida().scan(None, ctx, Config(), root)


def test_this_project_follows_the_guide():
    findings, detail = _scan(ROOT)
    assert [(f.rule_id, f.message) for f in findings] == [] and "controlli sul terminale" in detail


def test_a_program_that_gets_it_wrong(tmp_path):
    (tmp_path / "AGENTS.md").write_text("# Prova\n\n## Da dove si comincia\n\nstato, commands, describe\n\n"
                                        "## Cosa sapere\n\n## I verbi\n", encoding="utf-8")
    (tmp_path / "prova.py").write_text(PROVA_PY, encoding="utf-8")
    (tmp_path / "prova.cmd").write_text('@echo off\r\nrem prova dalla riga di comando, senza finestra\r\n'
                                        '"%PROVA_PYTHON%" "%~dp0prova.py" %*\r\n', encoding="utf-8", newline="")
    (tmp_path / "prova.sh").write_text('#!/bin/sh\n# prova dalla riga di comando, senza finestra\n'
                                       'exec "$PROVA_PYTHON" "$(dirname "$0")/prova.py" "$@"\n', encoding="utf-8",
                                       newline="")
    assert lanciatori(tmp_path) == ["prova"]
    findings, _ = _scan(tmp_path)
    rules = {f.rule_id for f in findings}
    messaggi = " ".join(f.message for f in findings)
    assert {"guida-agents", "guida-rimandi", "guida-lanciatori", "guida-nomi", "guida-stato"} <= rules, messaggi
    assert "«i comandi che fanno il grosso del lavoro»" in messaggi and "fuori ordine" in messaggi
    assert ".gitattributes" in messaggi and "Note.Crea" in messaggi


def test_not_applicable_without_the_system(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    ok, why = Guida().applicable(build_context(tmp_path))
    assert not ok and "sistema dei comandi" in why


def test_english_programs_are_not_held_to_italian_titles(tmp_path):
    (tmp_path / "AGENTS.md").write_text("# THE X for agents\n\n## Where to start\n\nstato, commands, describe\n",
                                        encoding="utf-8")
    assert not [f for f in controlla_file(tmp_path, "x") if f.rule_id == "guida-agents"]
