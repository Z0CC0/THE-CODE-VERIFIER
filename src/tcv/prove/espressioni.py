"""Le espressioni regolari guardate da vicino: con che carattere comincia un percorso, cosa contiene un gruppo.

`^/[a-z]+$` lascia passare solo percorsi del sito stesso (`//altro.sito` no); `(\\d{4})` preso con `m.group(1)` e' un
numero anche se il modello intorno accetta di tutto."""

from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING

from tcv.lingua import M_
from tcv.prove.dominio import (
    Dato,
    Elenco,
    Motivo,
    Oggetto,
    Prova,
    Valore,
    prova_da_modello,
    scritto,
    testi,
    unione,
)
from tcv.tools.flow import _chars_of, _class_end

if TYPE_CHECKING:
    from tcv.prove.cammino import Cammino

_CAMBIANO_SITO = set("/\\ ")   # "//sito", "/\\sito": per il browser e' un altro sito


class _NonSiCapisce(Exception):
    pass


def prove_da_modello(modello: str, opzioni_sicure: bool, intero: bool, motivo: Motivo, *, dall_inizio: bool = False) -> list[Prova]:
    """Tutto cio' che prova un'espressione regolare superata. `dall_inizio`: il confronto parte dal primo carattere."""
    out = []
    trovata = prova_da_modello(modello, opzioni_sicure, intero, motivo)
    if trovata is not None:
        out.append(trovata)
    if opzioni_sicure and _percorso_interno(modello, intero, dall_inizio):
        out.append(Prova("interno", (motivo,)))
    return out


def _percorso_interno(modello: str, intero: bool, dall_inizio: bool) -> bool:
    """Il testo comincia con una barra sola, seguita da un carattere che si conosce (o da niente)."""
    if not (intero or dall_inizio or modello.startswith("^")):
        return False
    corpo = modello.removeprefix("^").replace("\\/", "/")
    chiuso = intero or (corpo.endswith("$") and not corpo.endswith("\\$"))
    corpo = corpo.removesuffix("$") if chiuso else corpo
    if not corpo.startswith("/") or corpo[1:2] in ("?", "*", "+", "{"):
        return False
    try:
        primi, vuoto, fine = _sequenza(corpo, 1)
    except (_NonSiCapisce, IndexError):
        return False
    return fine == len(corpo) and not primi & _CAMBIANO_SITO and (chiuso or not vuoto)


def _alternative(s: str, i: int) -> tuple[set[str], bool, int]:
    primi, vuoto, i = _sequenza(s, i)
    while i < len(s) and s[i] == "|":
        altri, anche, i = _sequenza(s, i + 1)
        primi, vuoto = primi | altri, vuoto or anche
    return primi, vuoto, i


def _sequenza(s: str, i: int) -> tuple[set[str], bool, int]:
    """(con che caratteri puo' cominciare, se puo' essere vuota, dove finisce)."""
    primi: set[str] = set()
    vuoto = True
    while i < len(s) and s[i] not in "|)":
        suoi, puo_mancare, i = _atomo(s, i)
        if i < len(s) and s[i] in "?*+{":
            puo_mancare |= s[i] in "?*" or bool(re.match(r"\{0?,|\{0\}", s[i:]))
            i = s.index("}", i) + 1 if s[i] == "{" else i + 1
            if i < len(s) and s[i] in "?+":
                i += 1
        if vuoto:
            if suoi is None:
                raise _NonSiCapisce
            primi |= suoi
            vuoto = puo_mancare
    return primi, vuoto, i


def _atomo(s: str, i: int) -> tuple[set[str] | None, bool, int]:
    """Come _sequenza, per un pezzo solo; None: qualunque carattere, o quasi."""
    c = s[i]
    if c == "(":
        inizio = re.match(r"\((?:\?:|\?P?<\w+>|(?!\?))", s[i:])
        if inizio is None:
            raise _NonSiCapisce
        primi, vuoto, fine = _alternative(s, i + inizio.end())
        if s[fine] != ")":
            raise _NonSiCapisce
        return primi, vuoto, fine + 1
    fine = _class_end(s, i) + 1 if c == "[" else i + 2 if c == "\\" else i + 1
    atomo = s[i:fine]
    if c in "^$" or re.match(r"\\[bBAZz0-9k]", atomo):
        raise _NonSiCapisce
    trovati = _chars_of(atomo if c in "[\\" else re.escape(atomo))
    if c == "." or atomo.startswith("[^") or trovati is None or re.search(r"\\[^dw./\-_~@:=+%,&?#]", atomo):
        return None, False, fine
    return trovati, False, fine


# ------------------------------------------------------------------ i gruppi
def _gruppi(modello: str) -> list[tuple[str | None, str]]:
    """(nome, modello) di ogni gruppo, nell'ordine; il primo e' tutto il modello."""
    out: list[tuple[str | None, str]] = [(None, modello.removeprefix("^").removesuffix("$"))]
    aperti: list[tuple[int, int]] = []   # (posto in out o -1, dove comincia)
    i = 0
    while i < len(modello):
        c = modello[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i = _class_end(modello, i) + 1
            continue
        if c == "(":
            m = re.match(r"\((?:\?P?<(\w+)>|(\?))?", modello[i:])
            assert m is not None
            if m.group(2):
                aperti.append((-1, i))
            else:
                out.append((m.group(1), ""))
                aperti.append((len(out) - 1, i + m.end()))
        elif c == ")" and aperti:
            quale, da = aperti.pop()
            if quale >= 0:
                out[quale] = (out[quale][0], modello[da:i])
        i += 1
    return out


def corrispondenza(modello: str, opzioni_sicure: bool) -> Valore:
    """Cio' che restituisce re.fullmatch, re.search, exec: da qui si prendono i gruppi."""
    return frozenset({Oggetto("corrispondenza", (modello, opzioni_sicure))})


def gruppo(c: Cammino, e: ast.AST, o: Oggetto, quale: str) -> Valore:
    """`m.group(1)`, `m["anno"]`: il testo che ha soddisfatto quella parte del modello (o niente)."""
    modello, sicure = o.dati  # type: ignore[misc]
    tutti = _gruppi(modello)
    suo = next((x for i, (nome, x) in enumerate(tutti) if quale in (str(i), nome)), None)
    nuovo = next(iter(c.nuovo()))[0]
    if suo is None:
        return frozenset({(nuovo,)})
    p = prova_da_modello(suo, sicure, True, c.perche(e, M_("preso con l'espressione regolare {modello}", modello=modello[:60])))
    return frozenset({(Dato(nuovo.chi, (p,) if p is not None else (), testo=True),)})


def gruppi(c: Cammino, e: ast.AST, o: Oggetto) -> list[Valore]:
    """Tutti, dal primo in poi: `anno, mese = m.groups()`."""
    return [gruppo(c, e, o, str(i)) for i in range(1, len(_gruppi(o.dati[0])))]  # type: ignore[index]


def gruppo_scelto(c: Cammino, e: ast.AST, o: Oggetto, chiave: Valore) -> Valore:
    nota = testi(chiave)
    return unione([gruppo(c, e, o, n) for n in nota]) if nota else c.nuovo()


def metodo(c: Cammino, e: ast.Call, m: str, o: Oggetto, args: list[Valore]) -> Valore | None:
    """group(), groups(), groupdict() di Python."""
    if m == "group":
        scelti = [gruppo_scelto(c, e, o, a) for a in args or [scritto("0")]]
        return scelti[0] if len(scelti) == 1 else frozenset({Oggetto("tupla", tuple(scelti))})
    if m == "groups" and not args:
        return frozenset({Oggetto("tupla", tuple(gruppi(c, e, o)))})
    if m == "groupdict" and not args:
        return frozenset({Oggetto("campi", tuple((n, gruppo(c, e, o, n)) for n, _ in _gruppi(o.dati[0]) if n))})  # type: ignore[index]
    return None


def tutte(v: Valore) -> Valore:
    """re.finditer, matchAll: una corrispondenza per volta."""
    return frozenset({Elenco(v)})
