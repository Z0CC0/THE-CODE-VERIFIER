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
    titoli = [h.strip().lower() for h in re.findall(r"^#{2,3}\s+(.+)$", _testo("AGENTS.md"), re.M)]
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
