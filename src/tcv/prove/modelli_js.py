"""I modelli di pagina di JavaScript scritti nel codice: nunjucks, Handlebars, Mustache, EJS.

Il testo del modello deve essere tutto nel codice, con ogni dato in un punto dove i caratteri protetti bastano. Un
segnaposto che non protegge (`{{{x}}}`, `<%- x %>`, `|safe`) o un testo dichiarato gia' pronto non prova niente."""

from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING

from tcv.prove.dominio import (
    DAL_MODELLO,
    Oggetto,
    Prova,
    Stato,
    Valore,
    dato,
    motivi_sicuri,
    scritto,
    testi,
)

if TYPE_CHECKING:
    from tcv.prove.javascript import CamminoJs

_COMPONGONO = {"nunjucks.renderString": "nunjucks", "mustache.render": "mustache", "ejs.render": "ejs", "handlebars.render": "handlebars"}
_PREPARANO = {"handlebars.compile": "handlebars", "ejs.compile": "ejs"}
_SPENTA = re.compile(r"\bSafeString\b|\bmarkSafe\b|\bnoEscape\b|\bautoescape\s*:(?!\s*true\b)|\bescape\s*:|\bMustache\.(?:escape|tags)\s*=", re.IGNORECASE)
_BAFFI = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)
_EJS = re.compile(r"<%(.*?)%>", re.DOTALL)


def chiama(c: CamminoJs, e: ast.Call, nome: str, args: list[Valore], stato: Stato) -> Valore | None:
    nome = nome[:1].lower() + nome[1:]
    if nome in ("nunjucks.Environment", "nunjucks.configure"):
        return frozenset({Oggetto("ambiente", "nunjucks")})
    if nome in _COMPONGONO and args:
        return _pagina(c, e, args[0], _COMPONGONO[nome])
    if nome in _PREPARANO and args:
        return frozenset({Oggetto("modello", (_PREPARANO[nome], args[0]))})
    if isinstance(e.func, ast.Attribute):
        if e.func.attr == "renderString" and args and _solo(c.val(e.func.value, stato)) == Oggetto("ambiente", "nunjucks"):
            return _pagina(c, e, args[0], "nunjucks")
        return None
    o = _solo(c.val(e.func, stato)) if isinstance(e.func, (ast.Name, ast.Call)) else None
    if o is not None and o.tipo == "modello" and isinstance(o.dati, tuple):
        return _pagina(c, e, o.dati[1], o.dati[0])
    return None


def _solo(v: Valore) -> Oggetto | None:
    a = next(iter(v)) if len(v) == 1 else None
    return a if isinstance(a, Oggetto) else None


def _pagina(c: CamminoJs, e: ast.Call, modello: Valore, stile: str) -> Valore | None:
    """La pagina che esce dal modello, se ogni dato ci entra protetto."""
    if any(_SPENTA.search(c.tutto.sorgenti.get(rel, "")) for rel in c.tutto.vicini(c.modulo)):
        return None
    for t in testi(modello) or [None]:
        uguale = None if t is None else _come_jinja(t, stile)
        if uguale is None or motivi_sicuri("modello", scritto(uguale)) is None:
            return None
    return dato(None, Prova("html-pulito", (c.perche(e, DAL_MODELLO),)), testo=True)


def _come_jinja(t: str, stile: str) -> str | None:
    """Lo stesso modello con i segnaposto di Jinja; None se uno non protegge."""
    if stile == "nunjucks":
        return t
    if "{{{" in t or re.search(r"\{\{\s*[&=>~]|<%[-_]", t):
        return None

    def segnaposto(m: re.Match) -> str:
        dentro = m.group(1).strip()
        if stile == "ejs":
            return "{{ x }}" if dentro.startswith("=") else ""
        return "" if dentro[:1] in ("#", "/", "^", "!") or dentro == "else" else "{{ x }}"
    return (_EJS if stile == "ejs" else _BAFFI).sub(segnaposto, t)
