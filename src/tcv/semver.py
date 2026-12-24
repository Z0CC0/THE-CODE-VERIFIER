"""Versioni e intervalli di npm (semver), quanto basta per sapere se un intervallo accetta una versione.

Gestisce `1.2.3`, `^1.2.3`, `~1.2.3`, `>=1.2.3 <2`, `1.2.x`, `1.x`, `*`, `1.2.3 - 2.3.4`, `a || b`.
Le versioni di prova (`1.0.0-beta.1`) valgono solo se l'intervallo le nomina con la stessa base.
"""

from __future__ import annotations

import re

_V = re.compile(r"^v?(\d+)(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def versione(testo: str) -> tuple[int, int, int, str] | None:
    m = _V.match(testo.strip())
    if not m or any(x and not x.isdigit() for x in m.group(2, 3)):
        return None
    return int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), m.group(4) or ""


def _chiave(v: tuple[int, int, int, str]) -> tuple:
    # una versione di prova viene prima della stessa senza suffisso
    return (v[0], v[1], v[2], 0 if v[3] else 1, v[3])


def confronta(a: str, b: str) -> int:
    va, vb = versione(a), versione(b)
    if not va or not vb:
        return 0
    ka, kb = _chiave(va), _chiave(vb)
    return (ka > kb) - (ka < kb)


def _parziale(testo: str) -> tuple[list[int], str] | None:
    """`1.2.x` -> ([1, 2], ""), `*` -> ([], "")."""
    testo = testo.strip().lstrip("v=")
    if testo in ("", "*", "x", "X", "latest"):
        return [], ""
    m = _V.match(testo)
    if not m:
        return None
    parti = []
    for x in m.group(1, 2, 3):
        if x is None or not x.isdigit():
            break
        parti.append(int(x))
    return parti, m.group(4) or ""


Versione = tuple[int, int, int, str]


def _completa(parti: list[int], pre: str = "") -> Versione:
    p = (parti + [0, 0, 0])[:3]
    return p[0], p[1], p[2], pre


def _sopra(parti: list[int]) -> Versione:
    """La prima versione fuori da `1.2` (-> 1.3.0) o da `1` (-> 2.0.0)."""
    alto = list(parti)
    alto[-1] += 1
    return _completa(alto)


def _comparatori(testo: str) -> list[tuple[str, Versione]] | None:
    """Un intervallo senza || -> elenco di (operatore, versione)."""
    testo = re.sub(r"\s*-\s+", " - ", testo.strip())
    if " - " in testo:
        a, b = testo.split(" - ", 1)
        pa, pb = _parziale(a), _parziale(b)
        if pa is None or pb is None:
            return None
        intervallo: list[tuple[str, Versione]] = [(">=", _completa(pa[0], pa[1]))]
        if len(pb[0]) == 3:
            intervallo.append(("<=", _completa(pb[0], pb[1])))
        elif pb[0]:
            intervallo.append(("<", _sopra(pb[0])))
        return intervallo
    out: list[tuple[str, Versione]] = []
    for pezzo in re.sub(r"([<>]=?|=|\^|~)\s+", r"\1", testo).split():
        m = re.match(r"^(\^|~>?|[<>]=?|=)?(.*)$", pezzo)
        if m is None:
            return None
        op, resto = (m.group(1) or ""), m.group(2)
        p = _parziale(resto)
        if p is None:
            return None
        parti, pre = p
        if not parti:
            continue  # * : qualsiasi
        base = _completa(parti, pre)
        if op in ("", "="):
            out += [("=", base)] if len(parti) == 3 else [(">=", base), ("<", _sopra(parti))]
        elif op == "^":
            if parti[0] > 0 or len(parti) == 1:
                alto = _sopra(parti[:1])
            elif len(parti) == 2 or parti[1] > 0:
                alto = _sopra(parti[:2])
            else:
                alto = _sopra(parti[:3])
            out += [(">=", base), ("<", alto)]
        elif op.startswith("~"):
            out += [(">=", base), ("<", _sopra(parti[:1] if len(parti) == 1 else parti[:2]))]
        else:
            out.append((op, base))
    return out


def soddisfa(ver: str, intervallo: str) -> bool:
    v = versione(ver)
    if not v:
        return False
    for alternativa in intervallo.split("||"):
        comp = _comparatori(alternativa)
        if comp is None:
            continue
        if v[3] and not any(c[1][3] and c[1][:3] == v[:3] for c in comp):
            continue  # versione di prova: solo se l'intervallo nomina una prova della stessa base
        kv = _chiave(v)
        ok = True
        for op, c in comp:
            kc = _chiave(c)
            if not {"=": kv == kc, ">": kv > kc, ">=": kv >= kc, "<": kv < kc, "<=": kv <= kc}[op]:
                ok = False
                break
        if ok:
            return True
    return False
