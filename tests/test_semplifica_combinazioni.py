"""Migliaia di cicli costruiti per combinazione: ogni riscrittura `safe` deve dare lo stesso risultato del ciclo.

Ogni funzione nasce da un'intestazione, una condizione, un elemento, un'azione e una fine diverse. TCV propone o tace;
dove propone con il livello `safe`, prima e dopo si eseguono sugli stessi ingressi e devono coincidere il risultato,
l'eccezione, l'ordine delle chiamate e cio' che resta del generatore.
"""

from __future__ import annotations

import itertools
import random

import pytest

from tcv.letture import albero_python
from tcv.semplificazioni.base import SAFE
from tcv.semplificazioni.python import proposte

TESTE = {"for v in voci:": [], "for v in list(voci)[1:]:": [], "for i, v in enumerate(voci):": [],
         "for v in voci: #": ["w = v"], "for v in voci: ##": ["if v is None:", "    continue"]}
CONDIZIONI = ["", "v", "not v", "v is not None and v > 1", "v in (1, 3) or not v", "segna(v)", "not (v and v != 2)",
              "v == cercato"]
ELEMENTI = ["v", "v * 2", "(v, 1)", "segna(v)", "str(v)", "1 if v else 0"]
# azione: (prima del ciclo, dentro, fine)
AZIONI = {
    "vero": ([], ["return True"], ["return False"]),
    "falso": ([], ["return False"], ["return True"]),
    "primo": ([], ["return @"], ["return None"]),
    "segnale": (["out = False"], ["out = True", "break"], ["return out, cercato"]),
    "scelto": (["out = cercato"], ["out = @", "break"], ["return [out]"]),
    "lista": (["out = []"], ["out.append(@)"], ["return out"]),
    "lista-usata": (["out = []"], ["out.append(@)"], ["segna(len(out))", "return out"]),
    "lista-e-ultimo": (["out = []"], ["out.append(@)"], ["return out, v"]),
    "lista-in-prova": (["out = []", "try:"], ["out.append(@)"], ["except TypeError:", "    segna(9)", "return out"]),
    "lista-dentro-la-prova": (["try:", "    out = []"], ["out.append(@)"],
                              ["except TypeError:", "    segna(9)", "return out"]),
    "altra-lista": (["out = [0]"], ["out.append(@)"], ["return out"]),
    "insieme": (["out = set()"], ["out.add(@)"], ["return out"]),
    "dizionario": (["out = {}"], ["out[v] = @"], ["return out"]),
    "somma": (["out = 0"], ["out += 1"], ["return out"]),
    "conta": (["out = {}"], ["if @ in out:", "    out[@] += 1", "else:", "    out[@] = 1"], ["return out"]),
    "gruppi": (["out = {}"], ["if @ not in out:", "    out[@] = []", "out[@].append(v)"], ["return out"]),
}


def _componi(testa: str, condizione: str, elemento: str, azione: str, salta: bool) -> str:
    prima, dentro, fine = AZIONI[azione]
    righe = ["def f(voci, cercato):"]
    righe += ["    " + r for r in prima]
    rientro = "        " if "try:" in prima else "    "
    righe.append(rientro + testa.rstrip(" #"))
    corpo = [*TESTE[testa]]
    azioni = [r.replace("@", elemento) for r in dentro]
    if condizione and salta:
        corpo += [f"if not ({condizione}):", "    continue", *azioni]
    elif condizione:
        corpo += [f"if {condizione}:", *("    " + r for r in azioni)]
    else:
        corpo += azioni
    righe += [rientro + "    " + r for r in corpo]
    return "\n".join([*righe, *("    " + r for r in fine)]) + "\n"


def _ingressi() -> list:
    caso = random.Random(120)  # tcv: ignore[B311] elenchi di prova sempre uguali
    valori = [None, 0, 1, 2, 3, 3, -1, 0.5, True, False, "", "ab"]
    elenchi = [[], [None], [0], [1], [3, 3, 1], [0, 0, 2, 2], [1, None, 3], ["", "ab", "ab"], [[1], 2], [{}, 1]]
    elenchi += [[caso.choice(valori) for _ in range(caso.randrange(2, 9))] for _ in range(8)]
    elenchi += [[caso.randrange(-3, 5) for _ in range(12)] for _ in range(4)]
    out: list[tuple] = [(lambda e=e: list(e), c) for e in elenchi for c in (1, None)]
    out += [(lambda e=e: (x for x in e), 3) for e in elenchi]
    return [*out, (lambda: None, 1), (lambda: {1: 7, 3: 9}, 3), (lambda: "aba", "a"), (lambda: range(5), 4)]


INGRESSI = _ingressi()


def _esito(f, segnate: list, voci, cercato) -> str:
    segnate.clear()
    try:
        esito = repr(f(voci, cercato))
    except Exception as exc:  # noqa: BLE001 - si confronta anche l'eccezione
        esito = type(exc).__name__
    resto = repr(list(voci)) if hasattr(voci, "__next__") else repr(voci)
    return f"{esito} | {segnate} | {resto}"


def _pronta(testo: str) -> tuple:
    segnate: list = []

    def segna(v):
        segnate.append(v)
        return v

    spazio = {"segna": segna}
    exec(compile(testo, "<collaudo>", "exec"), spazio)  # noqa: S102  # tcv: ignore[B102] solo il codice composto in questo file
    return spazio["f"], segnate


def _diversi(testo: str, nuovo: str) -> list[str]:
    (f, segnate), (g, segnate_dopo) = _pronta(testo), _pronta(nuovo)
    out = []
    for crea, cercato in INGRESSI:
        a, b = _esito(f, segnate, crea(), cercato), _esito(g, segnate_dopo, crea(), cercato)
        if a != b:
            out.append(f"{crea()!r}, {cercato!r}: prima {a}; dopo {b}")
    return out


@pytest.mark.parametrize("azione", AZIONI)
def test_ogni_riscrittura_sicura_da_lo_stesso(azione):
    provate = 0
    for testa, condizione, elemento, salta in itertools.product(TESTE, CONDIZIONI, ELEMENTI, (False, True)):
        if "@" not in "".join(AZIONI[azione][1]) and elemento != "v" or salta and not condizione:
            continue
        testo = _componi(testa, condizione, elemento, azione, salta)
        albero, errore = albero_python(testo)
        assert albero is not None, errore
        for p in proposte("prova.py", testo, albero, 120, 1):
            if p.livello != SAFE or p.dopo is None:
                continue
            righe = testo.split("\n")
            righe[p.inizio - 1:p.fine] = p.dopo.split("\n")
            diversi = _diversi(testo, "\n".join([*p.importa, *righe]))
            assert not diversi, f"{testo}\n--- dopo\n{p.dopo}\n--- {len(diversi)} diversi\n{diversi[0]}"
            provate += 1
    # Dove si legge la variabile del ciclo dopo la fine, o la lista riempita a meta' da un errore, niente e' `safe`
    assert (provate == 0) if azione in ("lista-e-ultimo", "lista-dentro-la-prova") else provate >= 8, provate
