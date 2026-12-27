"""PowerShell: la lista vuota riempita con `+=` in un `foreach` e' il ciclo stesso, assegnato alla variabile.

Non c'e' un lettore di PowerShell fuori da PowerShell: si guardano solo i cicli corti scritti su righe semplici, il
resto si lascia com'e'.
"""

from __future__ import annotations

import re

from tcv.lingua import M_
from tcv.letture import righe as in_righe
from tcv.semplificazioni.base import CHECK, LIMITE, RISPARMIO, Proposta, numero_righe

ESTENSIONI = (".ps1", ".psm1")
_VUOTA = re.compile(r"^(\s*)\$(\w+)\s*=\s*@\(\s*\)\s*$")
_CICLO = re.compile(r"^(\s*)foreach\s*\((.+)\)\s*\{\s*$", re.I)
_SE = re.compile(r"^if\s*\((.+)\)\s*\{$", re.I)
_SE_CORTO = re.compile(r"^if\s*\((.+)\)\s*\{\s*(\S.*?)\s*\}$", re.I)
_ASSEGNA = re.compile(r"^\$(\w+)\s*=\s*(?!=)\S.*$")
_CONTINUA = re.compile(r"[({\[,|+`]$|-\w+$|=$")   # la riga dopo ne fa parte: non e' un'istruzione intera
_DA_SOLO = re.compile(r"^(?:\+\+|--)|(?:\+\+|--)$|^\$[\w.:]+\s*[-+*/]?=(?!=)")  # `$x++` da solo non scrive niente
MAX_PASSI = 2       # assegnamenti prima del `+=`: di piu', su una riga, si leggono male


def proposte(testo: str, limite: int = LIMITE, minimo: int = RISPARMIO) -> list[Proposta]:
    righe, testi = in_righe(testo), _testi(testo)
    out = []
    for i, riga in enumerate(righe):
        m = None if i in testi else _VUOTA.match(riga)
        p = _ciclo(righe, i, m.group(1), m.group(2), limite, minimo) if m else None
        if p:
            out.append(p)
    return out


def _testi(testo: str) -> set[int]:
    """Le righe dentro un testo di piu' righe (@" ... "@) o un commento <# ... #>: non sono codice."""
    dentro, chiude = set(), ""
    for i, riga in enumerate(in_righe(testo)):
        if chiude:
            dentro.add(i)
            if (riga.startswith(chiude) if chiude.endswith("@") else chiude in riga):
                chiude = ""
        elif m := re.search(r"@([\"'])\s*$", riga):
            chiude = m.group(1) + "@"
        elif "<#" in riga and "#>" not in riga.split("<#", 1)[1]:
            chiude = "#>"
    return dentro


def _ciclo(righe: list[str], i: int, rientro: str, nome: str, limite: int, minimo: int) -> Proposta | None:
    testa = _CICLO.match(righe[i + 1]) if i + 1 < len(righe) else None
    if testa is None or testa.group(1) != rientro or _nomina(testa.group(2), nome):
        return None
    fine, commenti, corpo = _fino_alla_graffa(righe, i + 2, rientro)
    dentro = _corpo(corpo, nome)
    if dentro is None:
        return None
    dopo = "\n".join([*(rientro + c for c in commenti),
                      f"{rientro}${nome} = @(foreach ({testa.group(2).strip()}) {{ {dentro} }})"])
    risparmio = fine - i + 1 - numero_righe(dopo)
    if risparmio < minimo or max(len(r) for r in dopo.split("\n")) > limite:
        return None
    return Proposta("comprehension", i + 1, fine + 1, "\n".join(righe[i:fine + 1]), dopo, risparmio,
                    M_("la lista si riempie con `+=`, che ogni volta la ricopia tutta: il ciclo si puo' assegnare "
                       "direttamente alla variabile"), CHECK,
                    M_("`@(...)` serve: senza, con zero o un elemento `${nome}` non sarebbe piu' una lista. Se il ciclo "
                       "si interrompe per un errore, oggi `${nome}` tiene cio' che c'era gia'", nome=nome))


def _fino_alla_graffa(righe: list[str], da: int, rientro: str) -> tuple[int, list[str], list[str]]:
    """(riga della graffa che chiude il ciclo, commenti, istruzioni): niente istruzioni se la graffa non e' vicina."""
    fine = next((j for j in range(da, min(da + 12, len(righe))) if righe[j].rstrip() == rientro + "}"), da)
    piene = [r.strip() for r in righe[da:fine] if r.strip()]
    return fine, [r for r in piene if r.startswith("#")], [r for r in piene if not r.startswith("#")]


def _corpo(corpo: list[str], nome: str) -> str | None:
    """Le istruzioni del ciclo su una riga, con il valore al posto di `$nome += valore`; None se fa altro."""
    passi: list[str] = []
    while corpo and _ASSEGNA.match(corpo[0]) and not _aggiunta(corpo[0], nome):
        if _CONTINUA.search(corpo[0]) or _nomina(corpo[0], nome) or len(passi) == MAX_PASSI:
            return None
        passi.append(corpo.pop(0))
    condizione, messa = _con_se(corpo)
    valore = _aggiunta(messa, nome)
    if valore is None or _nomina(f"{condizione} {valore}", nome):
        return None
    return "; ".join([*passi, f"if ({condizione}) {{ {valore} }}" if condizione else valore])


def _con_se(corpo: list[str]) -> tuple[str, str]:
    """(condizione o «», istruzione) di cio' che resta nel ciclo: un'istruzione sola, o un `if` che ne ha una."""
    if len(corpo) == 3 and corpo[2] == "}" and (m := _SE.match(corpo[0])):
        return m.group(1), corpo[1]
    if len(corpo) != 1:
        return "", ""
    se = _SE_CORTO.match(corpo[0])
    return (se.group(1), se.group(2)) if se else ("", corpo[0])


def _aggiunta(istruzione: str, nome: str) -> str | None:
    """Il valore di `$nome += valore`, se l'istruzione e' solo quella."""
    m = re.match(rf"^\${re.escape(nome)}\s*\+=\s*(\S.*)$", istruzione, re.I)
    if m is None or _CONTINUA.search(m.group(1)) or _DA_SOLO.search(m.group(1)) or ";" in m.group(1) or "#" in m.group(1):
        return None
    return m.group(1).rstrip()


def _nomina(testo: str, nome: str) -> bool:
    return bool(re.search(rf"\$\{{?{re.escape(nome)}\b", testo, re.I))
