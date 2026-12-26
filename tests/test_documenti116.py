"""1.1.6, punti 79, 83 e 84: la documentazione dice il vero (caratteri, numeri, opzioni, titoli di THE COMMAND)."""

import re
from pathlib import Path

RADICE = Path(__file__).resolve().parents[1]
DOCUMENTI = ("AGENTS.md", "README.md", "README.en.md", "CLAUDE.md", "PLUGIN.md", "src/tcv/skill/SKILL.md")


def _testo(nome: str) -> str:
    return (RADICE / nome).read_text(encoding="utf-8")


# ------------------------------------------------------------------ 79. caratteri rotti e numero delle pagine
def test_documenti_senza_caratteri_rotti_da_doppia_codifica():
    """«piÃ¹», «vulnerabilitÃ », «criticalâ€¦info»: testo UTF-8 riletto come cp1252 e riscritto (AGENTS.md della 1.1.5)."""
    for nome in DOCUMENTI:
        for n, riga in enumerate(_testo(nome).splitlines(), 1):
            assert not re.search("Ã.|â€|Â[\u00a0-\u00bf]", riga), f"{nome}:{n}: {riga[:120]}"


def test_il_numero_delle_pagine_delle_regole_e_quello_vero():
    from tcv import pagine
    vere = len(pagine.tutte())
    dette = {"AGENTS.md": re.findall(r"le pagine delle regole \(dati di TCV, (\d+)\)", _testo("AGENTS.md")),
             "README.md": re.findall(r"pagine\.toml`, (\d+) pagine\)", _testo("README.md")),
             "README.en.md": re.findall(r"pagine\.toml`, (\d+) pages\)", _testo("README.en.md"))}
    for nome, numeri in dette.items():
        assert numeri and all(int(x) == vere for x in numeri), (nome, numeri, vere)


# ------------------------------------------------------------------ 83. i titoli di AGENTS.md per THE COMMAND
def test_agents_md_ha_le_parti_della_2_18_in_italiano_con_la_glossa_inglese():
    """check.py di THE COMMAND riconosce le parti dalle parole inglesi della 2.18 («where to start»...): senza, salta
    la riga («the page is not in English»). La glossa tra parentesi tiene il titolo italiano."""
    titoli = [h.strip().lower() for h in re.findall(r"^#{2,3}\s+(.+)$", _testo("AGENTS.md"), re.MULTILINE)]
    volute = ["where to start", "good to know", "where the state lives", "choices of this program"]
    posizioni = [next((i for i, t in enumerate(titoli) if v in t), -1) for v in volute]  # come check.py
    assert all(p >= 0 for p in posizioni) and posizioni == sorted(posizioni), titoli
    for italiano, inglese in (("da dove si comincia", "where to start"), ("cosa sapere", "good to know"),
                              ("dove sta lo stato", "where the state lives"),
                              ("scelte di questo programma", "choices of this program")):
        assert f"{italiano} ({inglese})" in titoli, italiano


def test_la_guida_di_tcv_trova_ancora_tutte_le_parti_di_agents_md():
    from tcv.tools import guida
    assert [f.message for f in guida.controlla_file(RADICE, "tcv") if f.rule_id == "guida-agents"] == []


# ------------------------------------------------------------------ 84. opzioni, strumenti scaricati, difetti noti
def _opzioni():
    """(comando, opzioni) per ogni opzione di ogni sottocomando che compare in --help."""
    import argparse

    from tcv.cli import build_parser

    def giro(parser, percorso):
        for azione in parser._actions:
            if isinstance(azione, argparse._SubParsersAction):
                for nome, sotto in azione.choices.items():
                    yield from giro(sotto, [*percorso, nome])
            elif azione.option_strings and azione.help != argparse.SUPPRESS and "--help" not in azione.option_strings:
                yield " ".join(percorso), azione.option_strings
    return list(giro(build_parser(), ["tcv"]))


def test_ogni_opzione_di_help_e_nei_due_readme():
    """Nella 1.1.5 sedici opzioni esistevano solo in --help (--skip, --timeout, --jobs, hook install --force...)."""
    opzioni = _opzioni()
    assert len(opzioni) > 100
    for nome in ("README.md", "README.en.md"):
        testo = _testo(nome)
        mancano = [f"{comando} {'/'.join(o)}" for comando, o in opzioni
                   if not any(re.search(re.escape(x) + r"(?![\w-])", testo) for x in o)]
        assert mancano == [], (nome, mancano)


def _paragrafo(nome: str, inizio: str) -> str:
    righe = [r for r in _testo(nome).splitlines() if r.startswith(inizio)]
    assert len(righe) == 1, (nome, inizio)
    return righe[0]


def test_la_lista_degli_scaricati_e_quella_del_catalogo():
    """Ogni strumento che TCV scarica e' nella lista dei due README; quelli che su Windows non si scaricano (phpstan e
    psalm, un .phar) sono detti solo per Linux e macOS, non lasciati intendere anche per Windows."""
    from tcv import download
    senza_windows = {n for n, c in download.CATALOG.items() if not any(k[0] == "windows" for k in c.assets)}
    for nome, inizio, solo in (("README.md", "Gli strumenti che pubblicano un eseguibile", "solo su Linux e macOS"),
                               ("README.en.md", "The tools that publish an executable", "only on Linux and macOS")):
        testo = _paragrafo(nome, inizio).lower()
        assert [n for n in download.CATALOG if n not in testo] == [], nome
        assert solo.lower() in testo, nome
        dopo = testo.split(solo.lower(), 1)[1]
        assert all(n in dopo for n in senza_windows), (nome, senza_windows)
        assert not any(n in testo.split(solo.lower(), 1)[0] for n in senza_windows), nome


def test_il_readme_nomina_gli_strumenti_senza_un_difetto_noto():
    """«ogni strumento trova un difetto noto» e' vero: test_real_tools ha un caso per ogni strumento esterno, e i
    pochi senza (SENZA_CASO) sono quelli che i README nominano."""
    import test_real_tools
    for nome, inizio, segno in (("README.md", "La CI esegue i test", "Senza un difetto noto:"),
                                ("README.en.md", "CI runs the tests", "Without a known defect:")):
        testo = _paragrafo(nome, inizio)
        assert segno in testo and "tests/test_real_tools.py" in testo, nome
        elenco = testo.split(segno, 1)[1].lower()
        assert all(n.split("-")[0] in elenco for n in test_real_tools.SENZA_CASO), (nome, elenco)
