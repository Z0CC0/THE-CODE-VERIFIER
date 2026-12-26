"""Strumento interno `redos`: espressioni regolari che possono metterci un tempo esponenziale.

Una ripetizione dentro un'altra ripetizione, quando quella interna da sola puo' riempire tutto
il corpo di quella esterna (`(a+)+`, `(\\w+\\s?)*`, `(.*,)*`), fa provare al motore un numero
esponenziale di combinazioni su un testo che quasi combacia: il programma si blocca. Le
espressioni scritte nel codice (Python `re.*("...")`, JavaScript `/.../` e `new RegExp("...")`)
si analizzano con il parser di Python, senza eseguirle. Le ripetizioni possessive e i gruppi
atomici non tornano indietro e non contano.

Gravita': medium nei file che ricevono dati dalla rete (un testo scelto da altri blocca il
server), low altrove (blocca solo chi lancia il programma con quel testo).
"""

from __future__ import annotations

import re
from pathlib import Path
from re import _parser as sre_parse  # type: ignore[attr-defined]  # il parser di re, Python 3.11+

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr

_PY = (".py", ".pyw")
_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
_PY_RE = re.compile(r"\bre\.(?:compile|match|search|fullmatch|findall|finditer|sub|subn|split)\(\s*"
                    r"(?P<p>[rRbBuU]{0,2})(?P<q>\"\"\"|'''|\"|')(?P<s>.*?)(?P=q)", re.S)
_JS_LETTERALE = re.compile(r"(?:^|[=(,:\[!&|?{};]|\breturn)\s*/(?P<s>(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/"
                           r"(?P<f>[dgimsuyv]*)", re.M)
_JS_COSTR = re.compile(r"\bRegExp\(\s*(?P<q>[\"'`])(?P<s>(?:\\.|(?!(?P=q)).)*)(?P=q)")
_MAX = sre_parse.MAXREPEAT
_RIPETIZIONI = {sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT}


def _sequenza(voci) -> list:
    """Il corpo di un gruppo, appiattito: i gruppi senza cattura o con cattura si aprono."""
    out = []
    for op, av in voci:
        if op is sre_parse.SUBPATTERN:
            out += _sequenza(av[3])
        else:
            out.append((op, av))
    return out


def _illimitata(op, av) -> bool:
    return op in _RIPETIZIONI and (av[1] is _MAX or av[1] >= 1000)


def _facoltativo(op, av) -> bool:
    return (op in _RIPETIZIONI and av[0] == 0) or op is sre_parse.AT


_ALFABETO = "".join(chr(c) for c in range(32, 127)) + "\t\n\u00e0\u00e9"
_CATEGORIE = {
    sre_parse.CATEGORY_DIGIT: str.isdigit, sre_parse.CATEGORY_NOT_DIGIT: lambda c: not c.isdigit(),
    sre_parse.CATEGORY_SPACE: str.isspace, sre_parse.CATEGORY_NOT_SPACE: lambda c: not c.isspace(),
    sre_parse.CATEGORY_WORD: lambda c: c.isalnum() or c == "_",
    sre_parse.CATEGORY_NOT_WORD: lambda c: not (c.isalnum() or c == "_"),
}


def _caratteri(op, av) -> set[str] | None:
    """I caratteri (di un alfabeto di prova) che un elemento da un carattere accetta; None se non e' da un
    carattere. Per una ripetizione, quelli del suo corpo se e' un elemento solo."""
    if op in _RIPETIZIONI:
        corpo = _sequenza(av[2])
        return _caratteri(*corpo[0]) if len(corpo) == 1 else None
    if op is sre_parse.LITERAL:
        return {chr(av)}
    if op is sre_parse.NOT_LITERAL:
        return {c for c in _ALFABETO if c != chr(av)}
    if op is sre_parse.ANY:
        return {c for c in _ALFABETO if c != "\n"}
    if op is sre_parse.CATEGORY and av in _CATEGORIE:
        return {c for c in _ALFABETO if _CATEGORIE[av](c)}
    if op is sre_parse.IN:
        return _caratteri_della_classe(av)
    return None


def _caratteri_della_classe(av) -> set[str]:
    """I caratteri di una classe [...]: lettere, intervalli e categorie, tutti gli altri se comincia con ^."""
    negato = any(o is sre_parse.NEGATE for o, _ in av)
    dentro: set[str] = set()
    for o, a in av:
        if o is sre_parse.LITERAL:
            dentro.add(chr(a))
        elif o is sre_parse.RANGE:
            dentro |= {c for c in _ALFABETO if a[0] <= ord(c) <= a[1]}
        elif o is sre_parse.CATEGORY and a in _CATEGORIE:
            dentro |= {c for c in _ALFABETO if _CATEGORIE[a](c)}
    return set(_ALFABETO) - dentro if negato else dentro


def _ambiguo(corpo) -> bool:
    """Il corpo di una ripetizione esterna si puo' riempire in piu' modi:
    - una ripetizione illimitata e tutto il resto facoltativo o fatto di caratteri che anche lei accetta
      (`(a+)+`, `(\\w+\\s?)*`, `(.*,)*`, `(x+x+)+`);
    - due ripetizioni illimitate vicine (anche a cavallo tra un giro e l'altro) con caratteri in comune
      (`(\\s*,\\s*)+`)."""
    seq = _sequenza(corpo)
    if len(seq) == 1 and seq[0][0] is sre_parse.BRANCH:
        return any(_ambiguo(ramo) for ramo in seq[0][1][1])
    interne = [i for i, (op, av) in enumerate(seq) if _illimitata(op, av)]
    for i in interne:
        sue = _caratteri(*seq[i])
        if all(_facoltativo(*seq[j]) or (sue is not None and (c := _caratteri(*seq[j])) and c & sue)
               for j in range(len(seq)) if j != i):
            return True
    coppie = list(zip(seq, seq[1:], strict=False)) + ([(seq[-1], seq[0])] if len(seq) >= 2 else [])
    for (o1, a1), (o2, a2) in coppie:
        if _illimitata(o1, a1) and _illimitata(o2, a2):
            c1, c2 = _caratteri(o1, a1), _caratteri(o2, a2)
            if c1 and c2 and c1 & c2:
                return True
    return False


def esponenziale(voci) -> bool:
    for op, av in voci:
        if op in _RIPETIZIONI:
            if (av[1] is _MAX or av[1] >= 1000) and _ambiguo(av[2]):
                return True
            if esponenziale(av[2]):
                return True
        elif op is sre_parse.SUBPATTERN:
            if esponenziale(av[3]):
                return True
        elif op is sre_parse.BRANCH:
            if any(esponenziale(r) for r in av[1]):
                return True
        elif op is sre_parse.ASSERT or op is sre_parse.ASSERT_NOT:
            if esponenziale(av[1]):
                return True
    return False


def _da_js(s: str) -> str:
    return re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", s)


def lento(schema: str) -> bool:
    try:
        return esponenziale(sre_parse.parse(schema))
    except (re.error, RecursionError, OverflowError, TypeError, ValueError, IndexError):
        return False  # sintassi che Python non conosce (\p{L}, flag v): non si giudica


def analizza(rel: str, testo: str, rete: bool) -> list[Finding]:
    candidati: list[tuple[int, str]] = []
    if rel.lower().endswith(_PY):
        for m in _PY_RE.finditer(testo):
            schema = m.group("s")
            if "r" not in m.group("p").lower():
                schema = schema.encode("utf-8", "backslashreplace").decode("unicode_escape", "replace")
            candidati.append((m.start(), schema))
    else:
        for m in _JS_LETTERALE.finditer(testo):
            candidati.append((m.start("s"), _da_js(m.group("s"))))
        for m in _JS_COSTR.finditer(testo):
            schema = m.group("s").replace("\\\\", "\\")
            candidati.append((m.start(), _da_js(schema)))
    out = []
    visti = set()
    for pos, schema in candidati:
        if len(schema) > 2000 or not lento(schema):
            continue
        riga = testo.count("\n", 0, pos) + 1
        if riga in visti:
            continue
        visti.add(riga)
        breve = schema if len(schema) <= 60 else schema[:57] + "..."
        if rete:
            msg = M_("espressione regolare con una ripetizione dentro un'altra ({breve}): su un testo che quasi "
                     "combacia ci mette un tempo esponenziale e blocca il programma (il file riceve dati dalla rete); "
                     "riscriverla senza ripetizioni annidate o limitare la lunghezza del testo", breve=breve)
        else:
            msg = M_("espressione regolare con una ripetizione dentro un'altra ({breve}): su un testo che quasi "
                     "combacia ci mette un tempo esponenziale e blocca il programma; riscriverla senza ripetizioni "
                     "annidate o limitare la lunghezza del testo", breve=breve)
        out.append(Finding(
            tool="redos", rule_id="regex-esponenziale", path=rel, line=riga, cwe=["CWE-1333"],
            severity=Severity.MEDIUM if rete else Severity.LOW,
            category=Category.SECURITY if rete else Category.BUG,
            message=msg))
    return out


class Redos(Tool):
    name = "redos"
    description = N_("Interno: espressioni regolari con tempo esponenziale (ripetizioni annidate), Python e JS/TS")
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(f.lower().endswith(_PY + _JS) for f in ctx.files), tr("nessun file Python o JavaScript/TypeScript")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.lower().endswith(_PY + _JS)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        from tcv.filters import _INGRESSI_RETE, _RETE_PY
        out: list[Finding] = []
        file = [f for f in ctx.scan_files if f.lower().endswith(_PY + _JS)]
        for rel in file:
            try:
                testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if len(testo) > 2_000_000 or ("re." not in testo and "/" not in testo):
                continue
            rete = bool((_RETE_PY if rel.lower().endswith(_PY) else _INGRESSI_RETE).search(testo))
            out += analizza(rel, testo, rete)
        return out, tr("{n} file", n=len(file))
