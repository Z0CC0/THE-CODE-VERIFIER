"""Aggiunge i testi inglesi alle pagine delle regole (`src/tcv/regole/<strumento>.pagine.toml`).

    python scripts/lingua_pagine.py <file.pagine.toml> <traduzioni.json>

`traduzioni.json` ha una voce per regola, con la stessa chiave della tabella TOML:

    {"B608": {"titolo": "...", "significa": "...", "perche": "...", "correggi": "..."}, "*": {...}}

Per ogni tabella i campi `titolo_en`, `significa_en`, `perche_en`, `correggi_en` vanno subito dopo `correggi`
(se c'erano gia' si sostituiscono). Le righe italiane restano identiche byte per byte: lo script lo controlla
rileggendo il file, e non scrive nulla se una regola manca o un controllo fallisce.
"""

from __future__ import annotations

import json
import re
import sys
import textwrap
import tomllib
from pathlib import Path

CAMPI = ("titolo", "significa", "perche", "correggi")
LARGHEZZA = 115
_TABELLA = re.compile(r"^\[(.+)\]\s*(#.*)?$")
_CAMPO = re.compile(r"^([A-Za-z_]+)\s*=\s*(.*)$")


def _chiave(testa: str) -> str:
    testa = testa.strip()
    return json.loads(testa) if testa.startswith('"') else testa


def _blocchi(righe: list[str]):
    """(chiave della tabella o None, campo o None, prima riga, ultima riga) per ogni campo, nell'ordine."""
    tabella = None
    i = 0
    while i < len(righe):
        riga = righe[i]
        m = _TABELLA.match(riga)
        if m:
            tabella = _chiave(m.group(1))
            i += 1
            continue
        m = _CAMPO.match(riga)
        if m:
            valore = m.group(2)
            fine = i
            for delim in ('"""', "'''"):
                if valore.startswith(delim) and valore.count(delim) == 1:
                    fine = i + 1
                    while fine < len(righe) and delim not in righe[fine]:
                        fine += 1
                    break
            yield tabella, m.group(1), i, fine
            i = fine + 1
            continue
        i += 1


def _multiriga(testo: str) -> list[str]:
    testo = testo.replace("\\", "\\\\").replace('"""', '""\\"')
    out: list[str] = []
    for n, paragrafo in enumerate(p for p in re.split(r"\n\s*\n", testo.strip()) if p.strip()):
        if n:
            out.append("")
        out += textwrap.wrap(" ".join(paragrafo.split()), LARGHEZZA, break_long_words=False, break_on_hyphens=False)
    return out


def unisci(sorgente: str, traduzioni: dict) -> str:
    righe = sorgente.split("\n")
    # via le righe _en scritte prima
    via: set[int] = set()
    for _tab, campo, inizio, fine in _blocchi(righe):
        if campo and campo.endswith("_en") and campo[:-3] in CAMPI:
            via.update(range(inizio, fine + 1))
    righe = [r for n, r in enumerate(righe) if n not in via]
    dopo: dict[int, str] = {}
    for tab, campo, _inizio, fine in _blocchi(righe):
        if campo == "correggi":
            dopo[fine] = tab
    mancano = [tab for tab in dopo.values() if tab not in traduzioni]
    if mancano:
        raise SystemExit(f"mancano le traduzioni di: {', '.join(map(str, mancano))}")
    out: list[str] = []
    for n, riga in enumerate(righe):
        out.append(riga)
        if n in dopo:
            voce = traduzioni[dopo[n]]
            vuoti = [c for c in CAMPI if not str(voce.get(c) or "").strip()]
            if vuoti:
                raise SystemExit(f"{dopo[n]}: campi vuoti {', '.join(vuoti)}")
            out.append("titolo_en = " + json.dumps(" ".join(voce["titolo"].split()), ensure_ascii=False))
            for c in CAMPI[1:]:
                out += [f'{c}_en = """', *_multiriga(voce[c]), '"""']
    return "\n".join(out)


def _controlla(prima: str, dopo: str, traduzioni: dict) -> None:
    a, b = tomllib.loads(prima), tomllib.loads(dopo)
    if list(a) != list(b):
        raise SystemExit("le tabelle sono cambiate")
    for tab, voce in a.items():
        italiano = {k: v for k, v in voce.items() if not k.endswith("_en")}
        nuovo = {k: v for k, v in b[tab].items() if not k.endswith("_en")}
        if italiano != nuovo:
            raise SystemExit(f"{tab}: i campi italiani sono cambiati")
        for c in CAMPI:
            if not str(b[tab].get(f"{c}_en") or "").strip():
                raise SystemExit(f"{tab}: manca {c}_en")
    senza = "\n".join(r for r in dopo.split("\n"))
    righe_it = [r for r in prima.split("\n")]
    if not all(r in senza.split("\n") for r in righe_it if r.strip()):
        raise SystemExit("una riga italiana non c'e' piu'")
    extra = set(traduzioni) - set(a)
    if extra:
        print(f"attenzione: traduzioni per tabelle che non esistono: {', '.join(map(str, extra))}", file=sys.stderr)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    percorso, tr = Path(argv[0]), Path(argv[1])
    prima = percorso.read_bytes().decode("utf-8")
    traduzioni = json.loads(tr.read_text(encoding="utf-8"))
    crlf = "\r\n" in prima
    testo = prima.replace("\r\n", "\n")
    dopo = unisci(testo, traduzioni)
    _controlla(testo, dopo, traduzioni)
    percorso.write_bytes((dopo.replace("\n", "\r\n") if crlf else dopo).encode("utf-8"))
    print(f"{percorso.name}: {len(tomllib.loads(dopo))} pagine con l'inglese")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
