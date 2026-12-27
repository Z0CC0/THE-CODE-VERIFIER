"""Il «dopo» di semplifica per Python da' davvero lo stesso risultato del «prima».

Per ogni forma: il codice di partenza (scritto qui, mai quello di un progetto) e quello riscritto si eseguono sugli
stessi ingressi: vuoti, un elemento, None, doppioni, valori falsi, generatori, elenchi che si rompono a meta'. Deve
essere uguale tutto cio' che chi chiama puo' vedere: il risultato, l'eccezione, cio' che resta del generatore. Per il
livello `check` c'e' anche l'ingresso in cui i due sono diversi: il rischio scritto accanto e' vero.

Si passa sempre da `python.proposte`, che usa py_modulo, py_giro, py_cicli, py_blocchi, py_testo e py_forma.
"""

from __future__ import annotations

import itertools
import sys
import textwrap
from dataclasses import dataclass

import pytest

from tcv.letture import albero_python
from tcv.semplificazioni import APPLICABILI
from tcv.semplificazioni.base import CHECK, SAFE, Proposta
from tcv.semplificazioni.python import proposte


class Rotto(Exception):
    """L'errore di un elenco che si rompe a meta'."""


def _rotto(prima: list):
    yield from prima
    raise Rotto


class V:
    """Un elemento con i campi che usano gli esempi; il confronto e' quello di sempre, per identita'."""

    def __init__(self, k, n, ok=True):
        self.k, self.n, self.ok = k, n, ok

    def __repr__(self):
        return f"V({self.k!r},{self.n!r},{self.ok!r})"


NUMERI = [[], [0], [5], [-1, 0, 1], [3, 3, 3, 9, 9], [10, 2, 30, 4], [None], [1, None, 2], [True, False, 7], [0.5, 2],
          ["a", 1], [[1], 2], list(range(-6, 14))]
TESTI = [[], [""], ["a"], ["a", "b", "a"], ["", " ", "x y", "a b c"], ["ab", None], [3], list("abracadabra")]
OGGETTI = [[], [V("a", 1)], [V("a", 0, False)], [V("a", 1), V("b", 5), V("a", 9), V("", 4, None)],
           [V("b", None), V("b", 2)], [V("a", 7, 0), None], [V("z", n, n % 2) for n in range(8)]]
SOLO_CHIAVI = [("a",), ("b",), ("c",), ("d",), ("",), ("A",), (None,), (1,), (0,), (True,), (2.0,)]


def _forme(elenchi: list) -> list:
    """Per ogni elenco: la lista, la tupla, un generatore e un generatore che si rompe alla fine."""
    out = []
    for e in elenchi:
        out += [lambda e=e: (list(e),), lambda e=e: (tuple(e),), lambda e=e: ((x for x in e),), lambda e=e: (_rotto(e),)]
    return [*out, lambda: (None,), lambda: (7,)]


def _con(primi: list, *altri) -> list:
    """Gli ingressi con in piu' ogni combinazione degli altri argomenti."""
    return [lambda p=p, r=resto: (*p(), *r) for p in primi for resto in itertools.product(*altri)]


def _fissi(valori: list[tuple]) -> list:
    return [lambda v=v: v for v in valori]


@dataclass
class Caso:
    nome: str
    regola: str
    livello: str
    codice: str                       # una funzione `f`
    ingressi: list                    # funzioni senza argomenti: danno gli argomenti di `f`, nuovi ogni volta
    diverso: object = None            # solo `check`: l'ingresso in cui i due danno risultati diversi
    contiene: str = ""                # un pezzo che ci deve essere nel «dopo»


def _esito(f, argomenti: tuple):
    """Cio' che chi chiama puo' vedere: risultato o eccezione, e cosa resta degli argomenti."""
    try:
        esito = ("ok", f(*argomenti))
        if hasattr(esito[1], "__next__"):
            esito = ("ok", list(esito[1]))
    except Exception as exc:  # noqa: BLE001 - si confronta anche l'eccezione
        esito = ("errore", type(exc).__name__)
    resto: list = []
    for a in argomenti:
        if hasattr(a, "__next__"):
            try:
                resto.append(("resta", list(a)))
            except Rotto:
                resto.append("si rompe")
        else:
            resto.append(a)
    return repr(esito), repr(resto)


def _funzione(testo: str, **nomi):
    spazio = {"V": V, **nomi}
    exec(compile(testo, "<collaudo>", "exec"), spazio)  # noqa: S102  # tcv: ignore[B102] solo il codice scritto in questo file
    return spazio["f"]


def riscritto(testo: str, p: Proposta) -> str:
    """Il testo con la proposta applicata e gli import che le servono."""
    righe = testo.split("\n")
    assert p.dopo is not None
    righe[p.inizio - 1:p.fine] = p.dopo.split("\n")
    return "\n".join([*p.importa, *righe])


def _proposta(caso: Caso) -> tuple[str, Proposta]:
    testo = textwrap.dedent(caso.codice).strip("\n") + "\n"
    albero, errore = albero_python(testo)
    assert albero is not None, errore
    trovate = proposte("prova.py", testo, albero)
    assert [p.regola for p in trovate] == [caso.regola], [(p.regola, p.dopo) for p in trovate]
    return testo, trovate[0]


CASI = [
    # ------------------------------------------------------------ un'altra funzione legge la variabile a meta' del ciclo
    Caso("lista global letta dalla condizione", "comprehension", CHECK, """
        def f(voci):
            global presi
            presi = []
            for v in voci:
                if posto(v):
                    presi.append(v * 2)
            return presi

        def posto(v):
            return len(presi) < 2

        presi = []
        """, _fissi([([],), ([1],), ([1, 2],)]), diverso=lambda: ([1, 2, 3, 4],)),
    Caso("lista letta da una funzione annidata", "comprehension", CHECK, """
        def f(voci):
            def posto():
                return len(presi) < 2
            presi = []
            for v in voci:
                if posto():
                    presi.append(v * 2)
            return presi
        """, _fissi([([],)]), diverso=lambda: ([1, 2, 3, 4],)),
    Caso("lista letta da una lambda", "comprehension", CHECK, """
        def f(voci):
            posto = lambda: len(presi) < 2
            presi = []
            for v in voci:
                if posto():
                    presi.append(v * 2)
            return presi
        """, _fissi([([],)]), diverso=lambda: ([1, 2, 3, 4],)),
    Caso("funzione annidata che la legge solo dopo", "comprehension", SAFE, """
        def f(voci):
            presi = []
            for v in voci:
                if v:
                    presi.append([v])
            def quanti():
                return len(presi)
            return presi, quanti()
        """, _forme(NUMERI)),
    # ------------------------------------------------------------ any-all
    Caso("any con return", "any-all", SAFE, """
        def f(voci):
            for v in voci:
                if v > 3:
                    return True
            return False
        """, _forme(NUMERI), contiene="any("),
    Caso("all con return", "any-all", SAFE, """
        def f(voci):
            for v in voci:
                if v <= 3:
                    return False
            return True
        """, _forme(NUMERI), contiene="all("),
    Caso("any con il nome cercato", "any-all", SAFE, """
        def f(voci, nome):
            trovato = False
            for v in voci:
                if v == nome:
                    trovato = True
                    break
            return trovato
        """, _con(_forme(TESTI), ["a", "", None, float("nan")]), contiene="any("),
    Caso("any con due passi e due nomi", "any-all", SAFE, """
        def f(voci):
            for a, b in voci:
                if a and b > 2:
                    return True
            return False
        """, _forme([[], [(1, 2)], [(0, 9), (1, 3)], [(1, 2, 3)], [("", None)], [("x", None)]])),
    Caso("segnale senza break", "any-all", CHECK, """
        def f(voci):
            brutto = False
            for v in voci:
                if v < 0:
                    brutto = True
            return brutto
        """, _fissi([([],), ([1, 2],), ([-1, 2],), ([3, -1, -2],)]), diverso=lambda: (iter([-1, 2, 3]),)),
    # ------------------------------------------------------------ first-match
    Caso("il primo con return", "first-match", SAFE, """
        def f(voci):
            for v in voci:
                if v.n and v.n > 1:
                    return v
            return None
        """, _forme(OGGETTI), contiene="next("),
    Caso("il primo, un suo campo e una riserva", "first-match", SAFE, """
        def f(voci, chiave):
            for v in voci:
                if v.k == chiave:
                    return v.n
            return -1
        """, _con(_forme(OGGETTI), ["a", "b", "manca"]), contiene=", -1)"),
    Caso("il primo in una variabile", "first-match", SAFE, """
        def f(voci):
            scelto = None
            for v in voci:
                if v.ok:
                    scelto = v
                    break
            return scelto, 1
        """, _forme(OGGETTI)),
    # ------------------------------------------------------------ comprehension
    Caso("lista filtrata", "comprehension", SAFE, """
        def f(voci):
            out = []
            for v in voci:
                if v:
                    out.append(v * 2)
            return out
        """, _forme(NUMERI), contiene="[v * 2 for v in voci if v]"),
    Caso("lista con un nome in mezzo", "comprehension", SAFE, """
        def f(voci):
            out = []
            for v in voci:
                corto = v.strip()
                if corto:
                    out.append(corto)
            return out
        """, _forme(TESTI)),
    Caso("lista saltando con continue", "comprehension", SAFE, """
        def f(voci):
            out = []
            for v in voci:
                if v is None:
                    continue
                out.append(str(v))
            return out
        """, _forme(NUMERI)),
    Caso("insieme", "comprehension", SAFE, """
        def f(voci):
            visti = set()
            for v in voci:
                if v.ok:
                    visti.add(v.k)
            return sorted(visti)
        """, _forme(OGGETTI)),
    Caso("dizionario", "comprehension", SAFE, """
        def f(voci):
            per_nome = {}
            for v in voci:
                if v.ok:
                    per_nome[v.k] = v.n
            return per_nome
        """, _forme(OGGETTI)),
    Caso("aggiunta a una lista che c'e' gia'", "comprehension", CHECK, """
        def f(voci, out):
            for v in voci:
                if not v:
                    continue
                doppio = v + v
                out.append(doppio)
            return len(out)
        """, [lambda v=v: (list(v), [9]) for v in NUMERI] + [lambda: (_rotto([1, 2]), [9])],
        diverso=lambda: ([1, 2], _SoloAppend())),
    # ------------------------------------------------------------ sum-count
    Caso("quanti", "sum-count", SAFE, """
        def f(voci):
            quanti = 0
            for v in voci:
                if v.ok:
                    quanti += 1
            return quanti
        """, _forme(OGGETTI), contiene="sum("),
    Caso("totale", "sum-count", CHECK, """
        def f(voci):
            totale = 0
            for v in voci:
                if v.ok:
                    totale += v.n
            return totale
        """, _fissi([([],), ([V("a", 1)],), ([V("a", 1), V("b", 5, False), V("c", 9)],)]),
        diverso=(lambda: ([V("a", 0.1) for _ in range(10)],)) if sys.version_info >= (3, 12) else None),
    Caso("testo unito", "sum-count", SAFE, """
        def f(voci):
            testo = ""
            for v in voci:
                if v:
                    testo += f"{v};"
            return testo
        """, _forme(TESTI), contiene='"".join('),
    Caso("il piu' grande", "sum-count", CHECK, """
        def f(voci):
            grande = None
            for v in voci:
                if grande is None or v > grande:
                    grande = v
            return grande
        """, _fissi([([],), ([3],), ([1, 7, 7, 2],), ([-3, -1],), ("bca",)]) + [lambda: (iter([2, 8]),)],
        diverso=lambda: ([None, 1],),
        contiene="max("),
    # ------------------------------------------------------------ group-by
    Caso("conteggio a mano con else", "group-by", SAFE, """
        def f(voci):
            conti = {}
            for v in voci:
                if v in conti:
                    conti[v] += 1
                else:
                    conti[v] = 1
            return conti, type(conti).__name__
        """, [*_forme(TESTI), lambda: ({"a": 5, "b": 2},)], contiene="Counter(v for v in voci)"),
    Caso("conteggio delle parole", "group-by", SAFE, """
        def f(testo):
            parole = testo.split()
            conti = {}
            for p in parole:
                if p not in conti:
                    conti[p] = 0
                conti[p] += 1
            return conti
        """, _fissi([("",), ("a b a",), ("  x ",), (None,)]), contiene="Counter(parole)"),
    Caso("gruppi a mano", "group-by", SAFE, """
        def f(voci):
            gruppi = {}
            for v in voci:
                if v.k in gruppi:
                    gruppi[v.k].append(v.n)
                else:
                    gruppi[v.k] = [v.n]
            return gruppi
        """, _forme(OGGETTI), contiene="setdefault("),
    # ------------------------------------------------------------ stdlib
    Caso("senza doppioni", "stdlib", CHECK, """
        def f(voci):
            viste = []
            for v in voci:
                if v not in viste:
                    viste.append(v)
            return viste
        """, _fissi([([],), (["a"],), (["b", "a", "b"],), ([1, True, 1.0, 0],), ([None, None],)]),
        diverso=lambda: ([[1], [1]],), contiene="dict.fromkeys("),
    Caso("fra due limiti", "stdlib", SAFE, """
        def f(n: int) -> int:
            if n < 0:
                n = 0
            if n > 255:
                n = 255
            return n
        """, _fissi([(n,) for n in (-300, -1, 0, 1, 128, 254, 255, 256, 9999)])),
    # ------------------------------------------------------------ lookup-table
    Caso("tabella con il tipo scritto", "lookup-table", SAFE, """
        def f(k: str):
            if k == "a":
                return 1
            if k == "b":
                return 2
            if k in ("c", "d"):
                return 3
            if k == "":
                return 4
            return 0
        """, _fissi(SOLO_CHIAVI), contiene=".get(k, 0)"),
    Caso("tabella senza sapere il tipo", "lookup-table", CHECK, """
        def f(k):
            if k == "a":
                return 1
            elif k == "b":
                return 2
            elif k == "c":
                return 3
            elif k == "d":
                return 4
            return None
        """, _fissi(SOLO_CHIAVI), diverso=lambda: (["a"],)),
    Caso("tabella in una variabile", "lookup-table", CHECK, """
        def f(k):
            colore = "grigio"
            if k == "a":
                colore = "rosso"
            elif k == "b":
                colore = "verde"
            elif k == "c":
                colore = "blu"
            elif k == "d":
                colore = "nero"
            return colore, k
        """, _fissi(SOLO_CHIAVI), diverso=lambda: ({},)),
    Caso("match con soli valori", "lookup-table", CHECK, """
        def f(k):
            match k:
                case "a":
                    return "x"
                case "b" | "c":
                    return "y"
                case "d":
                    return "z"
                case _:
                    return "?"
        """, _fissi(SOLO_CHIAVI), diverso=lambda: ([],)),
    # ------------------------------------------------------------ repeated-lines
    Caso("chiamate uguali tranne i valori", "repeated-lines", SAFE, """
        def f(fatte):
            fatte.append(("a", 1))
            fatte.append(("b", 2))
            fatte.append(("c", None))
            fatte.append(("d", 1))
            fatte.append(("a", 1))
            return fatte
        """, [lambda: ([],), lambda: (None,), lambda: (_PienaDopo(3),)]),
    Caso("voci di un dizionario", "repeated-lines", SAFE, """
        def f(d):
            d["rosso"] = 1
            d["verde"] = 2
            d["blu"] = 3
            d["nero"] = 4
            d["bianco"] = 5
            d["rosa"] = 6
            return d
        """, [lambda: ({},), lambda: ({"blu": 0},), lambda: ([],)]),
]


class _SoloAppend:
    """Un oggetto con append ma senza extend."""

    def __init__(self):
        self.dentro = []

    def append(self, v):
        self.dentro.append(v)

    def __len__(self):
        return len(self.dentro)


class _PienaDopo(list):
    """Una lista che rifiuta altri elementi dopo i primi n: cio' che e' entrato prima deve essere lo stesso."""

    def __init__(self, n: int):
        super().__init__()
        self.n = n

    def append(self, v):
        if len(self) >= self.n:
            raise Rotto
        super().append(v)


@pytest.mark.parametrize("caso", CASI, ids=[c.nome for c in CASI])
def test_prima_e_dopo_danno_lo_stesso(caso):
    testo, p = _proposta(caso)
    assert p.livello == caso.livello, (p.livello, p.rischio)
    assert (p.rischio is None) == (caso.livello == SAFE)
    assert p.risparmio >= 3 and caso.contiene in str(p.dopo)
    prima, dopo = _funzione(testo), _funzione(riscritto(testo, p))
    assert caso.ingressi
    for i, ingresso in enumerate(caso.ingressi):
        assert _esito(dopo, ingresso()) == _esito(prima, ingresso()), f"ingresso {i}: {ingresso()!r}\n{p.dopo}"


@pytest.mark.parametrize("caso", [c for c in CASI if c.livello == CHECK], ids=lambda c: c.nome)
def test_il_rischio_scritto_e_vero(caso):
    """Per i cambi da controllare: c'e' davvero un ingresso in cui prima e dopo sono diversi."""
    testo, p = _proposta(caso)
    if caso.diverso is None:
        pytest.skip("la differenza c'e' solo da Python 3.12")
    prima, dopo = _funzione(testo), _funzione(riscritto(testo, p))
    assert _esito(dopo, caso.diverso()) != _esito(prima, caso.diverso()), p.rischio


def test_ogni_regola_python_ha_la_sua_prova():
    provate = {c.regola for c in CASI} | {"with-close"}  # with-close: qui sotto, con i file veri
    assert provate == set(APPLICABILI) - {"promise-wrapper", "clippy-rewrite"}
