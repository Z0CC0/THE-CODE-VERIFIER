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
