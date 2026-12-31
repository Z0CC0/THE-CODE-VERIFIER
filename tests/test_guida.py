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


MOTORE_PY = r'''import json, sys
a = [x for x in sys.argv[1:] if x != "--data" and not x.startswith(("C:", "/")) and "dati" not in x]
USO = "uso: prova commands | describe <comando> | [exec] <comando> nome=valore … | run <file|-> | " \
      "inspect <percorso> | stato | eventi | py <file|->"
CMD = [
    {"id": "archivio.leggi", "sommario": "dove stanno i dati", "parametri": {}, "esempio": {}},
    {"id": "righe.elenco", "sommario": "le righe", "parametri": {}, "esempio": {}},
    {"id": "righe.leggi", "sommario": "una riga", "esempio": {"riga": "1"},
     "parametri": {"riga": {"tipo": "string", "obbligatorio": True}}},
    {"id": "bot.leggi", "sommario": "un bot", "esempio": {"bot": "1"},
     "parametri": {"bot": {"tipo": "string", "obbligatorio": True}}},
    {"id": "lavori.elenco", "sommario": "i lavori", "parametri": {}, "esempio": {}},
    {"id": "lavori.leggi", "sommario": "un lavoro", "esempio": {"lavoro": "1"},
     "parametri": {"lavoro": {"tipo": "lavoro", "obbligatorio": True}}},
    {"id": "calcoli.leggi", "sommario": "un calcolo, che e' un lavoro", "esempio": {"lavoro": "1"},
     "parametri": {"lavoro": {"tipo": "lavoro", "obbligatorio": True}}},
]
for c in CMD:
    c.update(lettura=True, irreversibile=False, note="", campi=[])
CMD.append({"id": "segni.cambia", "sommario": "segna una riga", "esempio": {"riga": "1"}, "lettura": False,
            "parametri": {"riga": {"tipo": "string", "obbligatorio": True}}, "irreversibile": False, "note": "",
            "campi": []})
def e8(cosa):
    if "--json" in a:
        print(json.dumps({"ok": False, "errore": f"prova: {cosa}; {USO}", "riga": None, "parametro": None}),
              file=sys.stderr)
    else:
        print(f"prova: {cosa}; {USO}", file=sys.stderr)
    sys.exit(1)
v = a[0] if a else ""
if v == "commands" and "--json" in a:
    print(json.dumps(CMD))
elif v == "commands":
    for c in CMD:
        print(f"{c['id']}  {c['sommario']}")
    print("Non sono comandi (serve una persona): niente")
elif v == "describe":
    c = next(c for c in CMD if c["id"] == a[1])
    print(f"{c['id']}: {c['sommario']}")
    print(f"esempio: prova exec {c['id']}" + "".join(f" {k}={x}" for k, x in c["esempio"].items()))
elif v == "eventi":
    pass
elif v == "exec" and a[1] == "cosa.inventata":
    print("cosa.inventata: comando sconosciuto; vedi «commands»", file=sys.stderr)
    sys.exit(1)
elif v == "stato" and "--dopo" in a:
    e8("--dopo non vale per stato")
elif v == "exec" and a[1] == "segni.cambia" and "--data" in sys.argv:
    e8("--data non vale per segni.cambia: il motore acceso usa la sua cartella dei dati")
elif v == "exec" and a[1] == "segni.cambia":
    nomi = [x.split("=")[0] for x in a[2:] if "=" in x]
    strani = [n for n in nomi if n != "riga"]
    if strani:
        print(f"segni.cambia: {strani[0]}: parametro sconosciuto; va bene: riga", file=sys.stderr)
    else:
        print("segni.cambia: riga: dato niente, va bene: string", file=sys.stderr)
    sys.exit(1)
elif v in ("stato", "inspect", "exec", "run"):
    e8("il motore è spento: avvialo con AVVIA")
else:
    e8(f"verbo sconosciuto «{v}»")
'''


def test_engine_program_with_the_engine_off(tmp_path):
    """2.20: a motore spento stato e inspect non si provano; py dopo i sette verbi e un'area senza id vanno bene."""
    (tmp_path / "AGENTS.md").write_text("# Prova\n\n## Da dove si comincia\n\nstato, commands, describe\n\n"
                                        "## Cosa sapere\n", encoding="utf-8")
    (tmp_path / "prova.py").write_text(MOTORE_PY, encoding="utf-8")
    (tmp_path / "prova.cmd").write_text('@echo off\r\nrem prova dalla riga di comando, senza finestra\r\n'
                                        '"%PROVA_PYTHON%" "%~dp0prova.py" %*\r\n', encoding="utf-8", newline="")
    (tmp_path / "prova.sh").write_text('#!/bin/sh\n# prova dalla riga di comando, senza finestra\n'
                                       'exec "$PROVA_PYTHON" "$(dirname "$0")/prova.py" "$@"\n', encoding="utf-8",
                                       newline="")
    findings, detail = _scan(tmp_path)
    terminale = [f for f in findings if f.path == f"prova.{'cmd' if sys.platform.startswith('win') else 'sh'}"]
    # archivio.leggi senza parametri e' una cosa sola (niente elenco); bot.leggi vuole un id: l'elenco serve
    assert sorted((f.rule_id, f.severity.value, f.message[:40]) for f in terminale) == [
        ("guida-letture", "low", "2.2: c'e' bot.leggi ma manca bot.elenco"),
        ("guida-motore", "info", "2.20: stato, stato --json e inspect non ")], \
        [(f.rule_id, f.message) for f in terminale]
    assert "controlli sul terminale" in detail


def test_e8_and_engine_messages():
    from tcv.tools.guida import e8_ok, motore_spento, uso
    base = f"quant: manca il verbo; {uso('quant')}"
    assert e8_ok("quant", base) and e8_ok("quant", base + " | py <file|->")
    assert not e8_ok("quant", base + " e altro") and not e8_ok("quant", "manca il verbo; " + uso("quant"))
    assert not e8_ok("quant", "quant: manca il verbo; uso: quant commands")
    assert motore_spento("quant", 1, "quant: il motore è spento: avvialo con AVVIA APP; " + uso("quant"))
    assert motore_spento("x", 1, "x: the engine is off; start it")
    assert not motore_spento("quant", 1, "quant: manca il verbo; " + uso("quant"))
    assert not motore_spento("quant", 0, "quant: il motore è spento")


def test_file_level_problems_of_one_tool_stay_separate():
    from tcv.dedup import deduplicate
    from tcv.models import Category, Finding, Severity
    def f(msg):
        return Finding(tool="guida", rule_id="guida-letture", message=msg, severity=Severity.LOW,
                       category=Category.QUALITY, path="quant.cmd")
    assert len(deduplicate([f("manca a.elenco"), f("manca b.elenco"), f("manca a.elenco")])) == 2


def test_v8_program_is_checked_with_english_texts(tmp_path):
    """Un programma v8 (THE COMMAND): l'ultima riga di commands in inglese fa controllare i testi della v8."""
    from tcv.tools.guida import TESTI, e8_ok, uso
    assert e8_ok("notes", f"notes: no verb; {uso('notes', 8)}", 8)
    assert e8_ok("notes", f"notes: no verb; {uso('notes', 8)} | py <file|->")
    assert not e8_ok("notes", f"notes: no verb; {uso('notes', 7)}", 8)
    assert TESTI[8]["e1"] == 'cosa.inventata: unknown command; see "commands"'
    (tmp_path / "AGENTS.md").write_text("# X\n\n## Where to start\n\nstatus, commands, describe\n\n## Good to know\n",
                                        encoding="utf-8")
    trovati = [f.message for f in controlla_file(tmp_path, "x")]
    assert "2.18: AGENTS.md non ha la parte «the seven verbs»" in trovati


def _controllo_v8(check: Path, cartella: Path) -> Path | None:
    """Il check.py della versione 8: TCV segue la 8 (conformance.json senza «spec»).

    Se il controllo trovato verifica un'altra versione (THE COMMAND e' passato alla 9 il 26/12/2026),
    si prende quello della 8, che dal 30/12/2026 si chiama 0.1.0, dal suo tag, in una cartella provvisoria.
    """
    import re
    import subprocess
    import tarfile
    m = re.search(r"^SPEC = \((\d+),", check.read_text(encoding="utf-8"), re.MULTILINE)
    if not m or m[1] == "8":
        return check
    repo = check.parent.parent
    archivio = cartella / "v8.tar"
    for tag in ("v0.1.0", "v8.0.0"):
        fatto = subprocess.run(["git", "-C", str(repo), "archive", "-o", str(archivio), tag, "conformance"],
                               capture_output=True, check=False)
        if fatto.returncode == 0 and archivio.is_file():
            break
    else:
        return None
    with tarfile.open(archivio) as t:
        t.extractall(cartella, filter="data")
    v8 = cartella / "conformance" / "check.py"
    return v8 if v8.is_file() else None


def test_this_project_passes_the_official_checker_when_available(monkeypatch, tmp_path):
    """Con TCV_COMMAND_CHECK si usa il controllo ufficiale di THE COMMAND (se e' su questo computer)."""
    import os

    import pytest
    scelto = os.environ.get("TCV_COMMAND_CHECK")
    check = Path(scelto or Path.home() / "Desktop" / "HUB" / "3. APP" / "CLAUDE" /
                 "THE HUB" / "THE COMMAND" / "conformance" / "check.py")
    if not check.is_file():
        pytest.skip("THE COMMAND non e' su questo computer")
    if not scelto:
        check = _controllo_v8(check, tmp_path)
        if check is None:
            pytest.skip("il controllo di THE COMMAND e' di un'altra versione e manca il tag v0.1.0")
    monkeypatch.setenv("TCV_COMMAND_CHECK", str(check))
    findings, detail = _scan(ROOT)
    assert [(f.rule_id, f.message) for f in findings] == [] and "controllo ufficiale di THE COMMAND" in detail


def test_rule_146_areas_counted_by_status_need_list_and_read():
    """v8: le aree che status conta hanno list e read; una cosa sola (archivio) ha il solo read."""
    from tcv.tools.guida import Controlli, _letture_v8
    k = Controlli(type("T", (), {"lanciatore": Path("x.cmd")})())
    k.aree_stato = ["note", "lavori"]
    _letture_v8(k, {"note.list", "note.read", "lavori.read", "archivio.read", "settings.read"})
    assert [f.message for f in k.problemi] == [
        "2.2/146: status conta l'area lavori, che deve avere list e read: manca lavori.list"]


def test_never_talks_to_a_real_engine(tmp_path):
    """La porta del motore punta sempre a una porta libera: <NOME>_PORT e quella di conformance.json."""
    from tcv.tools.guida import Terminale
    (tmp_path / "conformance.json").write_text(
        '{"program": "quant", "engine": {"launcher": "quant-engine", "port_env": "QUANT_PORTA", '
        '"data_env": "QUANT_DATA", "ready": "quant engine on"}}', encoding="utf-8")
    t = Terminale(tmp_path, "quant", tmp_path / "dati", 30)
    assert t.env["QUANT_PORTA"] == t.env["QUANT_PORT"] == str(t.porta) and t.porta > 1024
    assert t.env["QUANT_DATA"] == str(tmp_path / "dati")
    assert t.avvia_motore() == "manca " + ("quant-engine.cmd" if t.windows else "quant-engine.sh")
    senza = Terminale(tmp_path / "x", "notes", tmp_path / "d", 30)
    assert senza.env["NOTES_PORT"] == str(senza.porta) and not senza.motore_cfg


def test_silent_engine_does_not_hang(tmp_path):
    """Un motore che non stampa niente e non si chiude: TCV smette di aspettare, non resta bloccato."""
    import sys
    import time

    from tcv.tools import guida
    (tmp_path / "conformance.json").write_text('{"program": "muto", "engine": {"launcher": "muto-engine", '
                                              '"ready": "muto engine on"}}', encoding="utf-8")
    script = tmp_path / "muto.py"
    script.write_text("import time\ntime.sleep(120)\n", encoding="utf-8")
    if sys.platform.startswith("win"):
        (tmp_path / "muto-engine.cmd").write_text(f'@echo off\r\n"{sys.executable}" "{script}"\r\n', encoding="utf-8")
    else:
        (tmp_path / "muto-engine.sh").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}"\n', encoding="utf-8")
    t = guida.Terminale(tmp_path, "muto", tmp_path / "d", 30)
    inizio = time.monotonic()
    perche = t.avvia_motore(attesa=3)
    assert perche and "non e' partito" in perche and time.monotonic() - inizio < 30 and not t.ha_motore


def test_claude_md_counts_only_when_it_is_there(tmp_path):
    """CLAUDE.md can stay on the computer of who writes the program: missing is fine, without the pointer is not."""
    from tcv.tools.guida import controlla_file

    def rimandi():
        return [f.path for f in controlla_file(tmp_path, "prova") if f.rule_id == "guida-rimandi"]
    (tmp_path / "AGENTS.md").write_text("status, commands, describe\n", encoding="utf-8")
    assert rimandi() == [None]  # README.md manca
    (tmp_path / "README.md").write_text("Leggere AGENTS.md\n", encoding="utf-8")
    assert rimandi() == []
    (tmp_path / "CLAUDE.md").write_text("Regole\n", encoding="utf-8")
    assert rimandi() == ["CLAUDE.md"]
