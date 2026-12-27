"""I blocchi Python che non sono cicli: catene di confronti, righe tutte uguali, risorse chiuse a mano."""

from __future__ import annotations

import ast
from dataclasses import dataclass

from tcv.lingua import M_, Testo
from tcv.semplificazioni.py_cicli import _assegna, _costante, _di_riserva
from tcv.semplificazioni.py_forma import UNITA, Cambio
from tcv.semplificazioni.py_modulo import FUNZIONI, Modulo, fine_di
from tcv.semplificazioni.py_testo import NonSiPuo, Scrittore, con_forza, rilegge, semplice

MIN_CASI = 4        # rami di una catena, perche' la tabella si legga meglio
MIN_RIPETUTE = 5    # istruzioni di fila uguali tranne i valori
MAX_COLONNE = 3     # valori diversi per riga: oltre la tabella non si legge


# ---------------------------------------------------------------- catena di confronti -> tabella
@dataclass
class _Catena:
    """`if x == "a": return 1` ripetuto: che cosa si guarda, i casi, dove finisce."""

    soggetto: ast.expr
    casi: list[tuple[ast.expr, ast.expr]]
    riserva: ast.expr | None
    tolti: list[ast.stmt]
    variabile: str = ""     # assegna a questa variabile; «» se fa return


def tabella(mod: Modulo, ambito: ast.AST, blocco: list[ast.stmt], i: int) -> Cambio | None:
    catena, rientro = _catena(blocco, i), mod.rientro(blocco[i])
    if catena is None or rientro is None or not _tabella_buona(catena) or not _finisce_bene(catena, ambito):
        return None
    scr = Scrittore(mod)
    dopo = _scrivi_tabella(scr, catena, rientro, mod.limite)
    if max(len(r) for r in dopo.split("\n")) > mod.limite:
        return None
    sicura = _si_puo_cercare(mod, ambito, catena.soggetto)
    return Cambio("lookup-table", catena.tolti, dopo,
                  M_("{n} confronti di fila sullo stesso valore, ognuno con la sua risposta fissa: una tabella li dice "
                     "tutti insieme", n=len(catena.casi)),
                  rischio=None if sicura else _chiave_non_valida(scr.di(catena.soggetto).testo), unite=scr.unite)


def _catena(blocco: list[ast.stmt], i: int) -> _Catena | None:
    s = blocco[i]
    if isinstance(s, ast.Match):
        return _da_match(blocco, i, s)
    if not isinstance(s, ast.If):
        return None
    if i and (sopra := _da_if(blocco, i - 1)) and s in sopra.tolti:
        return None  # la catena comincia prima: si dice intera, dal suo inizio
    return _da_if(blocco, i)


def _finisce_bene(c: _Catena, ambito: ast.AST) -> bool:
    """Con i `return` si sa che cosa succede quando nessun caso va bene: c'e' un valore di riserva, o la funzione
    finisce li'."""
    return bool(c.variabile) or isinstance(ambito, FUNZIONI) and (
        c.riserva is not None or c.tolti[-1] is ambito.body[-1])


def _scrivi_tabella(scr: Scrittore, c: _Catena, rientro: str, limite: int) -> str:
    voci = [f"{scr.di(chiave).testo}: {scr.di(valore).testo}" for chiave, valore in c.casi]
    riserva = "" if c.riserva is None or _costante(c.riserva, None) else f", {scr.di(c.riserva).testo}"
    testa = f"{rientro}{c.variabile} = {{" if c.variabile else f"{rientro}return {{"
    coda = f"}}.get({scr.di(c.soggetto).testo}{riserva})"
    una = f"{testa}{', '.join(voci)}{coda}"
    if len(una) <= min(limite, 100):
        return una
    return "\n".join([testa, *(f"{rientro}{UNITA}{v}," for v in voci), rientro + coda])


def _chiave_non_valida(soggetto: str) -> Testo:
    return M_("vale se `{nome}` e' sempre un valore che puo' fare da chiave (testo, numero, None): con una lista o un "
              "dizionario la tabella solleva TypeError, i confronti di oggi passano al valore di riserva", nome=soggetto)


def _si_puo_cercare(mod: Modulo, ambito: ast.AST, soggetto: ast.expr) -> bool:
    """E' di sicuro un testo o un numero: parametro annotato cosi', o valore che si vede."""
    if not isinstance(soggetto, ast.Name):
        return False
    tipi = {"str", "int", "bool", "float", "bytes", "None"}
    nota = mod.annotazione(soggetto.id, ambito)
    if nota and set(nota.replace("Optional[", "None|").replace("]", "").split("|")) <= tipi:
        return True
    valori = mod.valori_di(soggetto.id, ambito)
    return valori is not None and all(
        isinstance(v, ast.JoinedStr) or isinstance(v, ast.Constant)
        or isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in ("str", "int", "len", "repr", "type")
        for v in valori)


def _tabella_buona(c: _Catena) -> bool:
    chiavi = [ast.unparse(k) for k, _ in c.casi]
    usati = {n.id for _, v in c.casi for n in ast.walk(v) if isinstance(n, ast.Name)}
    return (len(c.casi) >= MIN_CASI and len(set(chiavi)) == len(chiavi) and semplice(c.soggetto)
            and not isinstance(c.soggetto, ast.Constant) and _di_riserva(c.riserva)
            and all(_fisso(v) for _, v in c.casi) and c.variabile not in usati)


def _fisso(v: ast.expr) -> bool:
    """Un valore gia' pronto: fisso, un nome, un membro di un'enumerazione o una tupla di questi."""
    if isinstance(v, ast.Tuple):
        return all(_fisso(e) for e in v.elts)
    if isinstance(v, ast.Attribute):  # Colore.ROSSO si', self.nome no: leggerlo puo' fallire dove oggi non si legge
        return isinstance(v.value, ast.Name) and v.value.id[:1].isupper()
    if isinstance(v, ast.UnaryOp):
        return isinstance(v.operand, ast.Constant)
    return isinstance(v, ast.Constant)


def _confronto(test: ast.expr) -> tuple[ast.expr, list[ast.expr]] | None:
    """`x == "a"` -> (x, ["a"]); `x in ("a", "b")` -> (x, ["a", "b"])."""
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return None
    destra = test.comparators[0]
    if isinstance(test.ops[0], ast.Eq) and isinstance(destra, ast.Constant):
        return test.left, [destra]
    if isinstance(test.ops[0], ast.In) and isinstance(destra, (ast.Tuple, ast.List, ast.Set)) and destra.elts \
            and all(isinstance(e, ast.Constant) for e in destra.elts):
        return test.left, destra.elts
    return None


def _risposta(corpo: list[ast.stmt]) -> tuple[str, ast.expr] | None:
    """Il ramo fa solo `return valore` («», valore) o `x = valore` (x, valore)."""
    if len(corpo) != 1:
        return None
    s = corpo[0]
    if isinstance(s, ast.Return) and s.value is not None:
        return "", s.value
    if isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Name):
        return s.targets[0].id, s.value
    return None


@dataclass
class _Ramo:
    """`if soggetto == chiave: return risposta`, o `if soggetto in (chiavi): variabile = risposta`."""

    soggetto: ast.expr
    chiavi: list[ast.expr]
    variabile: str
    risposta: ast.expr


def _rami(s: ast.stmt) -> tuple[list[_Ramo], list[ast.stmt]]:
    """(i rami di `if/elif/elif`, cio' che c'e' nell'`else`); nessun ramo se uno non e' un confronto con una risposta
    fissa."""
    rami: list[_Ramo] = []
    altrimenti: list[ast.stmt] = [s]
    while len(altrimenti) == 1 and isinstance(altrimenti[0], ast.If):
        n = altrimenti[0]
        confrontato, risposta = _confronto(n.test), _risposta(n.body)
        if confrontato is None or risposta is None:
            return [], []
        rami.append(_Ramo(*confrontato, *risposta))
        altrimenti = n.orelse
    return rami, altrimenti


def _da_if(blocco: list[ast.stmt], i: int) -> _Catena | None:
    """Una catena `if/elif`, o piu' `if ...: return` di fila."""
    rami: list[_Ramo] = []
    tolti, altrimenti = [], None
    for s in blocco[i:]:
        ramo, resto = _rami(s)
        if not ramo:
            break
        rami += ramo
        tolti.append(s)
        if resto:
            altrimenti = _risposta(resto)
            if altrimenti is None:
                return None
            break
        if ramo[-1].variabile:
            break  # assegnamenti: solo una catena if/elif, due if di fila possono valere tutti e due
    return _con_riserva(blocco, i, _unita(rami, tolti, altrimenti)) if rami else None


def _unita(rami: list[_Ramo], tolti: list[ast.stmt], altrimenti: tuple[str, ast.expr] | None) -> _Catena | None:
    """I rami come catena, se guardano tutti lo stesso valore e rispondono tutti allo stesso modo."""
    nomi = {r.variabile for r in rami} | ({altrimenti[0]} if altrimenti else set())
    if len(nomi) != 1 or len({ast.unparse(r.soggetto) for r in rami}) != 1:
        return None
    casi = [(k, r.risposta) for r in rami for k in r.chiavi]
    return _Catena(rami[0].soggetto, casi, altrimenti[1] if altrimenti else None, tolti, nomi.pop())


def _con_riserva(blocco: list[ast.stmt], i: int, c: _Catena | None) -> _Catena | None:
    """Il valore quando nessun caso va bene: il return che segue, o cio' che la variabile valeva appena prima."""
    if c is None or c.riserva is not None:
        return c
    dopo = i + len(c.tolti)
    if not c.variabile:
        s = blocco[dopo] if dopo < len(blocco) else None
        if isinstance(s, ast.Return):
            c.riserva, c.tolti = s.value, [*c.tolti, s]
        elif s is not None:
            return None
        return c
    prima = blocco[i - 1] if i else None
    if isinstance(prima, ast.Assign) and len(prima.targets) == 1 and isinstance(prima.targets[0], ast.Name) \
            and prima.targets[0].id == c.variabile:
        c.riserva, c.tolti = prima.value, [prima, *c.tolti]
        return c
    return None


def _da_match(blocco: list[ast.stmt], i: int, s: ast.Match) -> _Catena | None:
    casi: list[tuple[ast.expr, ast.expr]] = []
    altrimenti, nomi = None, set()
    for caso in s.cases:
        letto = _risposta(caso.body)
        if letto is None or caso.guard is not None:
            return None
        nomi.add(letto[0])
        p = caso.pattern
        if isinstance(p, ast.MatchAs) and p.pattern is None and p.name is None:
            altrimenti = letto[1]
            continue
        parti = p.patterns if isinstance(p, ast.MatchOr) else [p]
        chiavi = [x.value for x in parti if isinstance(x, ast.MatchValue) and isinstance(x.value, ast.Constant)]
        if len(chiavi) != len(parti):
            return None
        casi += [(k, letto[1]) for k in chiavi]
    if len(nomi) != 1:
        return None
    return _con_riserva(blocco, i, _Catena(s.subject, casi, altrimenti, [s], nomi.pop()))


# ---------------------------------------------------------------- righe uguali tranne i valori -> ciclo
def ripetute(mod: Modulo, ambito: ast.AST, blocco: list[ast.stmt], i: int) -> Cambio | None:
    """Da `blocco[i]` in poi, istruzioni di fila che cambiano solo in qualche valore fisso."""
    fila = _fila(blocco, i)
    rientro = mod.rientro(blocco[i])
    if len(fila) < MIN_RIPETUTE or rientro is None:
        return None
    costanti = [_costanti(s) for s in fila]
    gruppi = _colonne_uguali(costanti)
    nomi = _nomi_colonne(mod, fila[0], [costanti[0][g[0]] for g in gruppi]) if len(gruppi) in range(1, MAX_COLONNE + 1) \
        else None
    if nomi is None:
        return None
    scr = Scrittore(mod)
    try:
        cambi = {id(costanti[0][j]): n for n, g in zip(nomi, gruppi, strict=True) for j in g}
        corpo = _istruzione_con_nomi(scr, fila[0], cambi)
        righe = [[scr.di(c[g[0]]).testo for g in gruppi] for c in costanti]
    except NonSiPuo:
        return None
    dopo = _ciclo_su_tabella(rientro, nomi, righe, corpo, mod.limite)
    if dopo is None:
        return None
    return Cambio("repeated-lines", fila, dopo,
                  M_("{n} istruzioni di fila uguali tranne i valori: un ciclo su una tabella le scrive una volta sola",
                     n=len(fila)))


def _fila(blocco: list[ast.stmt], i: int) -> list[ast.stmt]:
    s = blocco[i]
    if not _ripetibile(s):
        return []
    forma, fila = _forma(s), [s]
    if i and type(blocco[i - 1]) is type(s) and _ripetibile(blocco[i - 1]) and _forma(blocco[i - 1]) == forma:
        return []  # la fila comincia prima: si dice intera, dal suo inizio
    for t in blocco[i + 1:]:
        if type(t) is not type(s) or not _ripetibile(t) or _forma(t) != forma:
            break
        fila.append(t)
    return fila


def _ripetibile(s: ast.stmt) -> bool:
    """Una chiamata o un assegnamento a una voce (`x[...] = ...`): assegnare ogni volta un nome diverso non e' un
    ciclo."""
    if isinstance(s, ast.Expr):
        return isinstance(s.value, ast.Call)
    return isinstance(s, ast.Assign) and len(s.targets) == 1 and isinstance(s.targets[0], ast.Subscript)


def _costanti(s: ast.stmt) -> list[ast.Constant]:
    """I valori fissi dell'istruzione, sempre nello stesso ordine; quelli dentro le f-string no."""
    out: list[ast.Constant] = []
    pila: list[ast.AST] = [s]
    while pila:
        n = pila.pop(0)
        if isinstance(n, ast.JoinedStr):
            continue
        if isinstance(n, ast.Constant):
            out.append(n)
        pila = [*ast.iter_child_nodes(n), *pila]
    return out


def _chiave(c: ast.Constant) -> str:
    return f"{type(c.value).__name__}:{c.value!r}"


def _forma(s: ast.stmt) -> str:
    """L'istruzione con i valori fissi coperti: due istruzioni con la stessa forma differiscono solo in quelli."""
    posti = {id(c) for c in _costanti(s)}

    def di(n) -> str:
        if isinstance(n, ast.AST):
            if id(n) in posti:
                return "?"
            return f"{type(n).__name__}({','.join(di(v) for _c, v in ast.iter_fields(n))})"
        return f"[{','.join(di(v) for v in n)}]" if isinstance(n, list) else repr(n)

    return di(s)


def _colonne_uguali(costanti: list[list[ast.Constant]]) -> list[list[int]]:
    """Le posizioni dei valori che cambiano, unite quando hanno lo stesso valore in ogni istruzione."""
    gruppi: dict[tuple, list[int]] = {}
    for j in range(len(costanti[0])):
        gruppi.setdefault(tuple(_chiave(c[j]) for c in costanti), []).append(j)
    return [posti for valori, posti in gruppi.items() if len(set(valori)) > 1]


def _nomi_colonne(mod: Modulo, s: ast.stmt, primi: list[ast.Constant]) -> list[str] | None:
    """Un nome per colonna: quello del parametro se la chiamata lo scrive, se no name/value; mai uno gia' usato."""
    parole = {id(k.value): k.arg for k in ast.walk(s) if isinstance(k, ast.keyword) and k.arg}
    di_serie = ["value"] if len(primi) == 1 else ["name", "value", "extra"]
    out = []
    for c, serie in zip(primi, di_serie, strict=False):
        nome = parole.get(id(c), serie)
        nome = nome if nome.isidentifier() and nome not in out else serie
        if nome in mod.usi or nome in out:
            nome = next((x for x in (f"{nome}_", f"this_{nome}", f"{serie}_")
                         if x not in mod.usi and x not in out), "")
        if not nome:
            return None
        out.append(nome)
    return out


def _istruzione_con_nomi(scr: Scrittore, s: ast.stmt, nomi: dict[int, str]) -> str:
    """Il testo dell'istruzione con i nomi al posto dei valori che cambiano, su una riga."""
    from tcv.semplificazioni.py_testo import nome
    cambi = {k: nome(n) for k, n in nomi.items()}
    if isinstance(s, ast.Assign):
        return f"{scr.di(s.targets[0], cambi).testo} = {scr.di(s.value, cambi).testo}"
    if not isinstance(s, ast.Expr):
        raise NonSiPuo
    return scr.di(s.value, cambi).testo


def _ciclo_su_tabella(rientro: str, nomi: list[str], righe: list[list[str]], corpo: str, limite: int) -> str | None:
    voci = [r[0] if len(r) == 1 else f"({', '.join(r)})" for r in righe]
    testa, corpo = f"{rientro}for {', '.join(nomi)} in (", f"{rientro}{UNITA}{corpo}"
    if len(corpo) > limite:
        return None
    una = f"{testa}{', '.join(voci)}):"
    if len(una) <= limite:
        return f"{una}\n{corpo}"
    if len(righe[0]) == 1:  # un valore solo per riga: si riempiono le righe fino al limite
        piene, ora = [], ""
        for v in voci:
            if ora and len(rientro) + len(UNITA) + len(ora) + len(v) + 2 > limite:
                piene.append(ora)
                ora = ""
            ora += f"{' ' if ora else ''}{v},"
        voci = [*piene, ora]
    else:
        voci = [f"{v}," for v in voci]
    interne = [f"{rientro}{UNITA}{v}" for v in voci]
    return None if any(len(r) > limite for r in interne) else "\n".join([testa, *interne, f"{rientro}):", corpo])


# ---------------------------------------------------------------- try/finally che chiude -> with
def chiusura(mod: Modulo, ambito: ast.AST, blocco: list[ast.stmt], i: int) -> Cambio | None:
    """`f = open(...)`, poi `try: ... finally: f.close()`; o `lock.acquire()` e `lock.release()`."""
    prova, prima = blocco[i], blocco[i - 1] if i else None
    if prima is None or not isinstance(prova, ast.Try) or prova.handlers or prova.orelse or len(prova.finalbody) != 1:
        return None
    chiuso, scr = _chiude(prova.finalbody[0]), Scrittore(mod)
    if chiuso is None:
        return None
    risorsa, metodo = chiuso
    c = _con_release(mod, ambito, scr, prima, risorsa) if metodo == "release" else \
        _con_close(mod, scr, prima, prova, risorsa)
    rientro = mod.rientro(prova)
    if c is None or rientro is None or len(rientro + c.dopo) > mod.limite or prova.body[0].lineno == prova.lineno:
        return None
    corpo = mod.testo_righe(prova.lineno + 1, fine_di(prova.body[-1]))
    c.tolti, c.dopo, c.unite = [prima, prova], f"{rientro}{c.dopo}\n{corpo}", scr.unite
    return c


def _con_release(mod: Modulo, ambito: ast.AST, scr: Scrittore, prima: ast.stmt, risorsa: ast.expr) -> Cambio | None:
    if not _apre(prima, risorsa):
        return None
    rischio = None if _lucchetto(mod, ambito, risorsa) else \
        M_("vale se `{nome}` si puo' usare con `with` (i lucchetti di threading, multiprocessing e asyncio si')",
           nome=ast.unparse(risorsa))
    return Cambio("with-close", [], f"with {scr.di(risorsa).testo}:",
                  M_("acquire e release scritti a mano: `with` rilascia il lucchetto da solo, anche se c'e' un errore"),
                  rischio=rischio)


def _con_close(mod: Modulo, scr: Scrittore, prima: ast.stmt, prova: ast.Try, risorsa: ast.expr) -> Cambio | None:
    letto = _assegna(prima)
    if letto is None or not rilegge(letto[0], risorsa) or not isinstance(letto[1], ast.Call) \
            or _cambia(prova.body, letto[0]):
        return None
    valore, importa = scr.di(letto[1]).testo, []
    if ast.unparse(letto[1].func) != "open":
        closing = mod.importato("contextlib", "closing")
        valore = f"{closing or 'closing'}({valore})"
        importa = [] if closing else ["from contextlib import closing"]
    return Cambio("with-close", [], f"with {valore} as {letto[0]}:",
                  M_("la risorsa si chiude a mano in un `finally`: `with` la chiude da solo, anche se c'e' un errore"),
                  importa=importa)


def _chiude(s: ast.stmt) -> tuple[ast.expr, str] | None:
    """`x.close()` o `x.release()` -> (x, metodo)."""
    c = s.value if isinstance(s, ast.Expr) else None
    if isinstance(c, ast.Call) and not c.args and not c.keywords and isinstance(c.func, ast.Attribute) \
            and c.func.attr in ("close", "release") and semplice(c.func.value):
        return c.func.value, c.func.attr
    return None


def _apre(s: ast.stmt, risorsa: ast.expr) -> bool:
    c = s.value if isinstance(s, ast.Expr) else None
    return (isinstance(c, ast.Call) and not c.args and not c.keywords and isinstance(c.func, ast.Attribute)
            and c.func.attr == "acquire" and rilegge(ast.unparse(risorsa), c.func.value))


def _lucchetto(mod: Modulo, ambito: ast.AST, risorsa: ast.expr) -> bool:
    """Assegnato da Lock(), RLock(), Semaphore()... nello stesso ambito o in cima al file."""
    if not isinstance(risorsa, ast.Name):
        return False
    valori = mod.valori_di(risorsa.id, ambito) or mod.valori_di(risorsa.id, mod.albero) or []
    return bool(valori) and all(isinstance(v, ast.Call) and ast.unparse(v.func).split(".")[-1] in (
        "Lock", "RLock", "Semaphore", "BoundedSemaphore", "Condition") for v in valori)


def _cambia(corpo: list[ast.stmt], nome: str) -> bool:
    return any(isinstance(n, ast.Name) and n.id == nome and not isinstance(n.ctx, ast.Load)
               for s in corpo for n in ast.walk(s))


# ---------------------------------------------------------------- tenere un numero fra due limiti
def limiti(mod: Modulo, ambito: ast.AST, blocco: list[ast.stmt], i: int) -> Cambio | None:
    """`if x < a: x = a` e poi `if x > b: x = b`: e' `x = min(max(x, a), b)`."""
    if i + 1 >= len(blocco):
        return None
    primo, secondo = _limite(blocco[i]), _limite(blocco[i + 1])
    if primo is None or secondo is None or primo[0] != secondo[0] or primo[1] == secondo[1]:
        return None
    x, scr = primo[0], Scrittore(mod)
    if any(isinstance(n, ast.Name) and n.id == x for l in (primo[2], secondo[2]) for n in ast.walk(l)):
        return None
    a, b = (con_forza(scr.di(l), 1) for l in (primo[2], secondo[2]))
    rientro = mod.rientro(blocco[i])
    if rientro is None:
        return None
    return Cambio("stdlib", [blocco[i], blocco[i + 1]], f"{rientro}{x} = {secondo[1]}({primo[1]}({x}, {a}), {b})",
                  M_("due confronti per tenere `{nome}` fra due limiti: `min` e `max` lo dicono in una riga", nome=x),
                  unite=scr.unite)


def _limite(s: ast.stmt) -> tuple[str, str, ast.expr] | None:
    """`if x < a: x = a` -> (x, "max", a); `if x > b: x = b` -> (x, "min", b)."""
    if not isinstance(s, ast.If) or s.orelse or len(s.body) != 1:
        return None
    t, c = s.body[0], s.test
    if not (isinstance(t, ast.Assign) and len(t.targets) == 1 and isinstance(t.targets[0], ast.Name)
            and isinstance(c, ast.Compare) and len(c.ops) == 1 and isinstance(c.left, ast.Name)
            and isinstance(c.ops[0], (ast.Lt, ast.Gt)) and c.left.id == t.targets[0].id
            and semplice(t.value) and ast.unparse(t.value) == ast.unparse(c.comparators[0])):
        return None
    return c.left.id, "max" if isinstance(c.ops[0], ast.Lt) else "min", t.value


__all__ = ["chiusura", "limiti", "ripetute", "tabella"]
