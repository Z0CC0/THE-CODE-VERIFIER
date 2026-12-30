"""Il cammino delle prove dentro una funzione Python: istruzione per istruzione, che cosa e' provato di ogni valore.

Diverso da `flow` (che cerca i pericoli e nel dubbio segnala): qui nel dubbio non si prova niente. Un controllo conta
solo per le istruzioni che si raggiungono dopo averlo superato; un ramo, un ciclo, un except, una variabile cambiata
dopo lo fanno perdere."""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import replace
from itertools import count
from typing import TYPE_CHECKING, ClassVar

from tcv.lingua import M_, Testo
from tcv.prove import formule
from tcv.prove.dominio import (
    GIUNTO,
    IGNOTO,
    INERTI,
    RICHIESTA,
    SITO,
    Dato,
    Elenco,
    Motivo,
    Oggetto,
    Prova,
    Stato,
    Valore,
    anonimo,
    concatena,
    conserva,
    dato,
    elementi_di,
    parla_di,
    pezzo_di_indirizzo,
    provato,
    scritto,
    testi,
    testo_scritto,
    unione,
    unisci_stati,
)
from tcv.tools.flow_base import Function, Module, _dotted

if TYPE_CHECKING:
    from tcv.prove.python import ProvePython

MAX_GIRI = 6
MAX_CHIAMATE = 5         # funzioni del progetto una dentro l'altra
_numeri = count(1)       # ogni dato che nasce ha un numero suo: due letture diverse non si confondono mai


class TroppoLungo(Exception):
    """L'analisi si ferma: nessuna prova."""


class Cammino:
    istruzioni: ClassVar[dict[type, Callable]]    # in fondo al file; javascript.py ne cambia alcune
    espressioni: ClassVar[dict[type, Callable]]

    def __init__(self, tutto: ProvePython, modulo: Module, funzione: Function | None, *, registra: bool,
                 livello: int = 0, cattura: dict[str, list] | None = None):
        self.tutto, self.an, self.modulo, self.funzione = tutto, tutto.an, modulo, funzione
        self.lib = tutto.lib  # cosa provano le funzioni di quel linguaggio
        self.registra, self.livello, self.cattura = registra, livello, cattura if cattura is not None else {}
        self.ambito = funzione.qual if funzione else modulo.name
        self.legami = tutto.legami_di(funzione.node if funzione else modulo.tree)
        self.cicli: list[tuple[list[Stato], list[Stato]]] = []   # (break, continue)
        self.tentativi: list[list[Stato]] = []                   # stati da cui un'eccezione puo' partire
        self.ritorni: list[tuple[ast.expr | None, Valore, Stato]] = []
        self.definite: dict[str, Stato] = {}
        self.di_una_chiamata = False   # si percorre la funzione con i valori di una chiamata sola, non di tutte
        self.genera = False
        self.finita: Stato | None = None   # lo stato alla fine del corpo, se ci si arriva
        self.cambiate_dentro = tutto.cambiate_dentro(funzione.node if funzione else modulo.tree)
        self.attese: set[int] = set()   # chiamate con `await` davanti
        self.osserva: tuple[str, str] | None = None   # ("self", "radice"): cosa si scrive in quel campo, percorrendo la funzione
        self.osservati: list[Valore] = []

    # -------------------------------------------------------------- strumenti
    def nuovo(self) -> Valore:
        """Un dato di cui non si sa niente, riconoscibile da qui in poi."""
        return dato(("nato", next(_numeri)))

    def campo(self, base: Valore, nome: str) -> Valore:
        """`opzioni.ordine`: lo stesso dato ogni volta che si legge, se la funzione non scrive quel campo."""
        a = next(iter(base)) if len(base) == 1 else None
        if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and a[0].chi is not None \
                and nome not in self.tutto.campi_scritti(self.funzione.node if self.funzione else self.modulo.tree):
            return dato(("campo", a[0].chi, nome))
        return self.nuovo()

    def _lascia(self, e: ast.expr, stato: Stato) -> None:
        """L'oggetto e' passato a una funzione che puo' cambiarlo: dei suoi campi non si sa piu' niente."""
        v = stato.nomi.get(e.id, frozenset()) if isinstance(e, ast.Name) else frozenset()
        for a in v:
            if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and a[0].chi is not None:
                stato.fatti = {k: p for k, p in stato.fatti.items() if not parla_di(k, a[0].chi)}

    def perche(self, nodo: ast.AST, testo: Testo) -> Motivo:
        return Motivo(testo, self.modulo.path, getattr(nodo, "lineno", 0))

    def nome_pieno(self, e: ast.AST, stato: Stato) -> str | None:
        """Il nome completo di una funzione o di un oggetto di modulo, seguiti gli import; None se e' una variabile."""
        nome = _dotted(e) if not isinstance(e, ast.Call) else None
        if nome is None:
            return None
        testa, _, resto = nome.partition(".")
        if testa in stato.nomi or (self.funzione is not None and self.legami.get(testa, 0) > 1):
            return None
        if self.funzione is not None and self.legami.get(testa) and f"{self.ambito}.{testa}" not in self.an.functions \
                and not self.tutto.solo_importato(self.funzione.node, testa):
            return None
        if self.tutto.legato_fuori(self.funzione, testa) and not self._annidata(testa):
            return None
        ambito = self.ambito
        while ambito and ambito != self.modulo.name:
            if f"{ambito}.{nome}" in self.an.functions:
                return f"{ambito}.{nome}"
            ambito = ambito.rpartition(".")[0]
        return self.tutto.nome_di_modulo(self.modulo, testa, resto)

    def _annidata(self, nome: str) -> bool:
        """Il nome e' una funzione definita in una delle funzioni che contengono questa."""
        ambito = self.ambito
        while ambito and ambito != self.modulo.name:
            fuori = self.an.functions.get(ambito)
            if f"{ambito}.{nome}" in self.an.functions and fuori is not None and self.tutto.legami_di(fuori.node).get(nome) == 1:
                return True
            ambito = ambito.rpartition(".")[0]
        return False

    # -------------------------------------------------------------- istruzioni
    def blocco(self, corpo: list[ast.stmt], stato: Stato | None) -> Stato | None:
        for s in corpo:
            if stato is None:
                return None
            stato = self.istruzione(s, stato)
            if stato is not None:
                for t in self.tentativi:
                    t.append(stato.copia())
        return stato

    def istruzione(self, s: ast.stmt, stato: Stato) -> Stato | None:
        fa = self.istruzioni.get(type(s))
        return fa(self, s, stato) if fa else stato

    def _i_funzione(self, s, stato: Stato) -> Stato:
        """Una funzione dentro un'altra: vede le variabili di fuori che nessuno cambia, come stanno adesso."""
        qual = f"{self.ambito}.{s.name}"
        if self.an.functions.get(qual) is not None and self.legami.get(s.name) == 1:
            self.definite[qual] = self.catturato(stato)
            if self.funzione is not None and (self.registra or getattr(self.cattura, "tutte", False)) and not self.tutto.in_corso(
                    self.an.functions[qual]):   # quelle del modulo si percorrono per conto loro
                self.tutto.cammina(self.an.functions[qual], self.definite[qual], registra=self.registra, cattura=self.cattura,
                                   livello=self.livello, di_una_chiamata=self.di_una_chiamata)
        return stato

    def catturato(self, stato: Stato) -> Stato:
        fuori = {n: v for n, v in stato.nomi.items() if self.legami.get(n, 0) <= 1 and n not in self.cambiate_dentro}
        return Stato(fuori, dict(stato.fatti))

    def _i_classe(self, s: ast.ClassDef, stato: Stato) -> Stato:
        return stato

    def _i_assegna(self, s: ast.Assign, stato: Stato) -> Stato:
        v = self.val(s.value, stato)
        for t in s.targets:
            self.assegna(t, v, stato, s.value)
        return stato

    def _i_assegna_tipo(self, s: ast.AnnAssign, stato: Stato) -> Stato:
        if s.value is not None:
            self.assegna(s.target, self.val(s.value, stato), stato, s.value)
        return stato

    def _i_aumenta(self, s: ast.AugAssign, stato: Stato) -> Stato:
        somma = ast.copy_location(ast.BinOp(s.target, s.op, s.value), s)
        self.assegna(s.target, self.val(somma, stato), stato)
        return stato

    def _i_ritorna(self, s: ast.Return, stato: Stato) -> None:
        v = stato.visto(self.val(s.value, stato)) if s.value is not None else scritto("None")
        self.annota(s, v)
        self.ritorni.append((s.value, v, stato))

    def _i_solleva(self, s: ast.Raise, stato: Stato) -> None:
        for x in (s.exc, s.cause):
            if x is not None:
                self.val(x, stato)

    def _i_esci(self, s: ast.Break, stato: Stato) -> None:
        if self.cicli:
            self.cicli[-1][0].append(stato)

    def _i_prosegui(self, s: ast.Continue, stato: Stato) -> None:
        if self.cicli:
            self.cicli[-1][1].append(stato)

    def _i_se(self, s: ast.If, stato: Stato) -> Stato | None:
        si, no = self.raffina(s.test, stato.copia(), True), self.raffina(s.test, stato.copia(), False)
        return unisci_stati([self.blocco(s.body, si), self.blocco(s.orelse, no)])

    def _i_con(self, s, stato: Stato) -> Stato | None:
        inghiotte = False
        for x in s.items:
            v = self.val(x.context_expr, stato)
            nome = (_dotted(x.context_expr) or "").rsplit(".", 1)[-1].lower()
            inghiotte |= any(p in nome for p in ("suppress", "ignor", "raises", "try", "catch"))
            if x.optional_vars is not None:
                self.assegna(x.optional_vars, v, stato)
        if not inghiotte:
            return self.blocco(s.body, stato)
        visti = [stato.copia()]
        self.tentativi.append(visti)
        fine = self.blocco(s.body, stato)
        self.tentativi.pop()
        return unisci_stati([fine, *visti])

    def _i_prova(self, s, stato: Stato) -> Stato | None:
        ovunque = [stato.copia()]   # da qualunque punto (anche da un return) si passa da `finally`
        self.tentativi.append(ovunque)
        dopo = self._senza_finally(s, stato)
        self.tentativi.pop()
        if not s.finalbody:
            return dopo
        self.blocco(s.finalbody, unisci_stati([x.copia() for x in ovunque]))
        return self.blocco(s.finalbody, dopo) if dopo is not None else None

    def _senza_finally(self, s, stato: Stato) -> Stato | None:
        visti = [stato.copia()]
        self.tentativi.append(visti)
        fine = self.blocco(s.body, stato)
        self.tentativi.pop()
        inizio = unisci_stati([*visti, fine])
        fini = [self.blocco(s.orelse, fine) if fine is not None else None]
        for h in s.handlers:
            dentro = inizio.copia() if inizio is not None else None
            if dentro is not None and h.name:
                dentro.nomi[h.name] = IGNOTO
            fini.append(self.blocco(h.body, dentro))
        return unisci_stati(fini)

    def _i_scegli(self, s: ast.Match, stato: Stato) -> Stato | None:
        self.val(s.subject, stato)
        resto: Stato | None = stato
        fini: list[Stato | None] = []
        for caso in s.cases:
            if resto is None:
                break
            dentro, resto = self._caso(s.subject, caso, resto)
            fini.append(self.blocco(caso.body, dentro))
        return unisci_stati([*fini, resto])

    def _caso(self, soggetto: ast.expr, caso: ast.match_case, stato: Stato) -> tuple[Stato | None, Stato | None]:
        """(lo stato dentro il caso, quello dei casi dopo)."""
        valori = _testi_del_caso(caso.pattern)
        dentro = stato.copia()
        for p in ast.walk(caso.pattern):
            nome = getattr(p, "name", None) or getattr(p, "rest", None)
            if isinstance(nome, str):
                dentro.nomi[nome] = IGNOTO
        if valori is not None:
            m = self.perche(caso.pattern, M_("confrontato con i valori scritti nel codice"))
            self.prova_su(soggetto, Prova("elenco", (m,)), dentro)
        if caso.guard is not None:
            return self.raffina(caso.guard, dentro, True), stato
        sempre = isinstance(caso.pattern, ast.MatchAs) and caso.pattern.pattern is None
        return dentro, None if sempre else stato

    def _i_togli(self, s: ast.Delete, stato: Stato) -> Stato:
        for t in s.targets:
            if isinstance(t, ast.Name):
                stato.nomi.pop(t.id, None)
                stato.nomi[t.id] = IGNOTO
        return stato

    def _i_espressione(self, s: ast.Expr, stato: Stato) -> Stato | None:
        self.val(s.value, stato)
        chiamata = s.value.value if isinstance(s.value, ast.Await) else s.value
        if isinstance(chiamata, ast.Call):
            nome = self.nome_pieno(chiamata.func, stato)
            if self.tutto.non_torna(nome) and self._eseguita(self.tutto.funzione(nome), chiamata):
                return None
            return self.lib.dopo(self, chiamata, nome or "", stato)
        return stato

    def _i_verifica(self, s: ast.Assert, stato: Stato) -> Stato:
        self.val(s.test, stato)  # un assert sparisce con python -O: non prova niente
        return stato

    def _i_ciclo(self, s, stato: Stato) -> Stato | None:
        testa = stato.copia()
        usciti: list[Stato] = []
        giri: list[Stato] = []
        for giro in range(MAX_GIRI + 1):
            self.cicli.append(([], []))
            dentro = self._entra(s, testa.copia())
            fine = self.blocco(s.body, dentro)
            usciti, seguiti = self.cicli.pop()
            giri = [x for x in (fine, *seguiti) if x is not None]
            nuova = unisci_stati([stato, *(_dimentica(x, stato) for x in giri)])
            if nuova is None or nuova == testa:
                break
            testa = nuova if giro < MAX_GIRI - 1 else self._ignora_i_cambiati(s, stato)
        finito = self._finisce(s, testa)
        formule.dopo_il_giro(self, s, giri, finito)
        dopo = self.blocco(s.orelse, finito) if s.orelse else finito
        return unisci_stati([dopo, *(_dimentica(x, stato) for x in usciti)])

    def _entra(self, s, stato: Stato) -> Stato | None:
        if isinstance(s, ast.While):
            return self.raffina(s.test, stato, True)
        v = self.val(s.iter, stato)
        self.assegna(s.target, self._fresco(elementi_di(v)), stato)
        return stato

    def _finisce(self, s, testa: Stato | None) -> Stato | None:
        if testa is None or not isinstance(s, ast.While):
            return testa
        return self.raffina(s.test, testa.copia(), False)

    def _ignora_i_cambiati(self, s, stato: Stato) -> Stato:
        """Il ciclo non si stabilizza: di cio' che cambia dentro non si sa niente."""
        out = stato.copia()
        for n in self.tutto.legami_di(s):
            out.nomi[n] = IGNOTO
        return out

    def _fresco(self, v: Valore) -> Valore:
        """L'elemento di un giro: un dato nuovo, riconoscibile fino al giro dopo."""
        return frozenset((replace(a[0], chi=("nato", next(_numeri))),)
                         if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and a[0].chi is None else a
                         for a in v)

    # -------------------------------------------------------------- assegnare
    def assegna(self, dove: ast.expr, v: Valore, stato: Stato, da: ast.expr | None = None) -> None:
        if isinstance(dove, ast.Name):
            stato.condizioni.pop(dove.id, None)
            if da is not None and isinstance(da, (ast.Compare, ast.BoolOp, ast.UnaryOp, ast.Call)):
                nomi = {n.id: stato.nomi.get(n.id) for n in ast.walk(da) if isinstance(n, ast.Name)}
                stato.condizioni[dove.id] = (da, tuple(sorted((n, x) for n, x in nomi.items() if x is not None)))
            if _mutabile(v) and isinstance(da, ast.Name):  # due nomi per la stessa lista
                stato.nomi[da.id] = v = IGNOTO
            elif da is not None and _mutabile(v) and self.tutto.cambiamenti.locale(
                    self.modulo, self.funzione.node if self.funzione else self.modulo.tree, dove.id, da):
                v = IGNOTO
            stato.nomi[dove.id] = v
        elif isinstance(dove, (ast.Tuple, ast.List)):
            self._assegna_tanti(dove, v, stato, da)
        elif isinstance(dove, ast.Starred):
            self.assegna(dove.value, IGNOTO, stato)
        elif isinstance(dove, ast.Subscript):
            self.aggiungi(dove.value, v, stato, dove.slice)
        elif isinstance(dove, ast.Attribute):
            self.val(dove.value, stato)
            if self.osserva == (_dotted(dove.value), dove.attr):
                self.osservati.append(stato.visto(v))
            if isinstance(dove.value, ast.Name) and any(isinstance(a, Oggetto) and a.tipo == "campi"
                                                        for a in stato.nomi.get(dove.value.id, ())):
                stato.nomi[dove.value.id] = IGNOTO

    def _assegna_tanti(self, dove, v: Valore, stato: Stato, da: ast.expr | None) -> None:
        semplici = not any(isinstance(x, ast.Starred) for x in dove.elts)
        parti: list[Valore] | None = None
        if semplici and isinstance(da, (ast.Tuple, ast.List)) and len(da.elts) == len(dove.elts):
            parti = [self.val(x, stato) for x in da.elts]
        elif semplici and v and all(isinstance(a, Oggetto) and a.tipo == "tupla" and isinstance(a.dati, tuple)
                                    and len(a.dati) == len(dove.elts) for a in v):
            parti = [unione(x) for x in zip(*(a.dati for a in v), strict=True)]
        elif semplici:
            parti = [self._fresco(elementi_di(v)) for _ in dove.elts]
        for t, x in zip(dove.elts, parti or [IGNOTO] * len(dove.elts), strict=True):
            self.assegna(t, x, stato)

    def aggiungi(self, contenitore: ast.expr, v: Valore, stato: Stato, chiave: ast.expr | None = None) -> None:
        """Il contenitore adesso tiene anche `v`."""
        if isinstance(contenitore, ast.Attribute):
            return
        if not isinstance(contenitore, ast.Name):
            nome = next((n.id for n in ast.walk(contenitore) if isinstance(n, ast.Name)), None)
            if nome in stato.nomi:
                stato.nomi[nome] = IGNOTO
            return
        vecchio = self.val(contenitore, stato)
        k = testo_scritto(next(iter(self.val(chiave, stato)))) if chiave is not None else None
        nuovi = set()
        for a in vecchio:
            if isinstance(a, Oggetto) and a.tipo == RICHIESTA or not isinstance(a, Elenco):  # dati['x'] = ...: non e' piu' cio' che e' arrivato
                nuovi.add((Dato(),))
            else:
                chiavi = unione([a.chiavi, self.val(chiave, stato) if chiave is not None else IGNOTO]) \
                    if a.chiavi is not None else None
                campi = tuple((c, x) for c, x in a.campi if c != k) + (((k, v),) if k is not None and a.chiavi is not None else ())
                nuovi.add(Elenco(unione([a.elementi, v]) if a.elementi else v, chiavi, campi if k is not None else ()))
        stato.nomi[contenitore.id] = frozenset(nuovi)

    # -------------------------------------------------------------- controlli
    def raffina(self, test: ast.expr, stato: Stato, vero: bool) -> Stato | None:
        """Lo stato quando il controllo da' quel risultato; None se non puo' darlo."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.raffina(test.operand, stato, not vero)
        if isinstance(test, ast.BoolOp):
            return self._raffina_bool(test, stato, vero)
        if isinstance(test, ast.Constant):
            return stato if bool(test.value) is vero else None
        if isinstance(test, ast.NamedExpr):
            self.assegna(test.target, self.val(test.value, stato), stato, test.value)
            return self.raffina(test.value, stato, vero)
        if isinstance(test, ast.Name) and test.id in stato.condizioni:
            espressione, nomi = stato.condizioni[test.id]
            if all(stato.nomi.get(n) == v for n, v in nomi):
                return self.raffina(espressione, stato, vero)
        if isinstance(test, ast.Name) and vero:
            v = stato.nomi.get(test.id, frozenset())
            pieni = v - {("None",), (), ("False",)}
            if pieni and pieni != v:  # `if not p: return` dopo una funzione che da' None se non va bene
                stato.nomi[test.id] = pieni
        if isinstance(test, ast.Compare):
            return self._raffina_confronto(test, stato, vero)
        self.val(test, stato)
        if isinstance(test, ast.BinOp) and isinstance(test.op, ast.Sub) and not vero:   # `if set(scelte) - COLONNE: rifiuta`
            self.lib.tutti_in(self, test.left, test.right, test, stato)
        if isinstance(test, ast.Await):
            test = test.value
            self.attese.add(id(test))
        if isinstance(test, ast.Call):
            return self._raffina_chiamata(test, stato, vero)
        return stato

    def _raffina_bool(self, test: ast.BoolOp, stato: Stato, vero: bool) -> Stato | None:
        tutti = isinstance(test.op, ast.And) is vero  # ogni parte ha quel risultato
        if tutti:
            avanti: Stato | None = stato
            for x in test.values:
                avanti = self.raffina(x, avanti, vero) if avanti is not None else None
            return avanti
        fini, resto = [], stato  # la prima parte che decide, con quelle prima al contrario
        for x in test.values:
            if resto is None:
                break
            fini.append(self.raffina(x, resto.copia(), vero))
            resto = self.raffina(x, resto.copia(), not vero)
        return unisci_stati(fini)

    def _raffina_confronto(self, test: ast.Compare, stato: Stato, vero: bool) -> Stato | None:
        sinistra = self.val(test.left, stato)
        destre = [self.val(x, stato) for x in test.comparators]
        if len(test.ops) != 1:
            return stato
        op, destro, destra = test.ops[0], test.comparators[0], destre[0]
        if isinstance(op, (ast.In, ast.NotIn)):
            if isinstance(op, ast.In) is vero:
                self._appartiene(test, destro, destra, stato)
            else:
                self._non_contiene(test, destro, stato)
        elif isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
            uguale = isinstance(op, (ast.Eq, ast.Is)) is vero
            if _e_none(destro):
                return self._raffina_none(test.left, stato, uguale)
            if uguale:
                self._uguali(test, sinistra, destra, stato)
        elif isinstance(op, (ast.LtE, ast.Lt, ast.GtE, ast.Gt)) and vero:   # `set(scelte) <= COLONNE`
            minore = isinstance(op, (ast.LtE, ast.Lt))
            self.lib.tutti_in(self, test.left if minore else destro, destro if minore else test.left, test, stato)
        return stato

    def _raffina_none(self, e: ast.expr, stato: Stato, e_none: bool) -> Stato | None:
        """`m is None` dopo `m = re.fullmatch(...)`; `p is not None` dopo una funzione che da' None se non va bene."""
        if isinstance(e, ast.Name):
            v = stato.nomi.get(e.id)
            if v is not None and ("None",) in v and len(v) > 1:
                stato.nomi[e.id] = frozenset({("None",)}) if e_none else v - {("None",)}
            espressione = stato.condizioni.get(e.id, (None, ()))[0]
            if isinstance(espressione, ast.Call) and self.lib.da_confronto(self.nome_pieno(espressione.func, stato), espressione):
                return self.raffina(e, stato, not e_none)
        elif isinstance(e, ast.Call) and self.lib.da_confronto(self.nome_pieno(e.func, stato), e):
            return self._raffina_chiamata(e, stato, not e_none)
        return stato

    def _appartiene(self, test: ast.Compare, destro: ast.expr, destra: Valore, stato: Stato) -> None:
        """`x in ELENCO` con un elenco scritto nel codice; `base in p.parents` con p risolto."""
        if isinstance(destro, ast.Attribute) and destro.attr == "parents" and self.affidabile(self.val(test.left, stato)):
            self.dentro(destro.value, test.left, test, stato)
            return
        if isinstance(test.left, ast.Call) and len(test.left.args) == 1 and _dotted(test.left.func) == "type":
            formule.nodo_ammesso(self, test.left.args[0], destra, test, stato)
        if all(isinstance(a, Elenco) and testi(_voci(a)) is not None for a in destra):
            nome = _dotted(destro if not isinstance(destro, ast.Call) else destro.func) or ""
            testo = M_("controllato sull'elenco fisso {nome}", nome=nome) if nome else \
                M_("controllato su un elenco fisso di valori")
            ammessi = unione(_voci(a) for a in destra if isinstance(a, Elenco))
            self.prova_su(test.left, Prova("elenco", (self.perche(test, testo),), con_il_vuoto(ammessi)), stato)
        elif len(destra) == 1 and isinstance(a := next(iter(destra)), Elenco) and a.chiavi is None and len(a.elementi) == 1:
            x = next(iter(a.elementi))   # `nome in os.listdir(BASE)`: e' uno di quei nomi
            for p in x[0].prove if isinstance(x, tuple) and len(x) == 1 and isinstance(x[0], Dato) else ():
                if p.come == "nome":
                    self.prova_su(test.left, p, stato)

    def _non_contiene(self, test: ast.Compare, destro: ast.expr, stato: Stato) -> None:
        """`".." not in nome`, `"/" not in nome`."""
        for t in testi(self.val(test.left, stato)) or []:
            if t in ("..", "/", "\\", "."):
                m = self.perche(test, M_("rifiutato se contiene «{testo}»", testo=t))
                self.prova_su(destro, Prova("senza", (m,), t), stato)

    def _uguali(self, test: ast.Compare, sinistra: Valore, destra: Valore, stato: Stato) -> None:
        for e, altro in ((test.left, destra), (test.comparators[0], sinistra)):
            if testi(altro) is not None:
                motivo = self.perche(test, M_("confrontato con un valore scritto nel codice"))
                self.prova_su(e, Prova("elenco", (motivo,), con_il_vuoto(altro)), stato)
                continue
            for a in altro if len(altro) == 1 else ():
                if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato):
                    for p in a[0].prove:
                        self.prova_su(e, p, stato)
        self._stessa_radice(test, stato)

    def _stessa_radice(self, test: ast.Compare, stato: Stato) -> None:
        """`os.path.commonpath([base, p]) == base`: p, gia' risolto, sta dentro base."""
        for e, base in ((test.left, test.comparators[0]), (test.comparators[0], test.left)):
            if not (isinstance(e, ast.Call) and self.nome_pieno(e.func, stato) in self.lib.STESSA_RADICE and len(e.args) == 1):
                continue
            parti = e.args[0].elts if isinstance(e.args[0], (ast.List, ast.Tuple)) else []
            uguali = [x for x in parti if ast.unparse(x) == ast.unparse(base)]
            altri = [x for x in parti if ast.unparse(x) != ast.unparse(base)]
            if uguali and len(altri) == 1 and self.affidabile(self.val(base, stato)):
                self.dentro(altri[0], base, test, stato)

    def dentro(self, e: ast.expr, base: ast.expr, dove: ast.AST, stato: Stato) -> None:
        """Il percorso, gia' risolto, e' stato controllato dentro la cartella `base` (che non arriva da fuori)."""
        prova = Prova("dentro", (self.perche(dove, M_("controllato che resti dentro la cartella {cartella}",
                                                      cartella=self.testo_di(base))),))
        v = self.val(e, stato)
        if len(v) == 1:
            self.dentro_di(next(iter(v)), prova, stato)
        elif isinstance(e, ast.Name) and e.id in stato.nomi:   # con un valore di riserva: vale per questa variabile
            self.tutti_dentro(e.id, prova, stato)

    def tutti_dentro(self, nome: str, prova: Prova, stato: Stato) -> None:
        stato.nomi[nome] = frozenset(_con_prova(a, prova) if isinstance(a, tuple) and isinstance(a[0], Dato) and a[0].risolto else a
                                     for a in stato.nomi[nome])

    def ferma(self, nome: str) -> bool:
        """La variabile ha un valore solo per tutta la funzione."""
        return self.legami.get(nome) == 1 and nome not in self.cambiate_dentro and not self.cicli

    def _da_cui_viene(self, nome: str, stato: Stato) -> str | None:
        """`u = new URL(q, BASE)`: la variabile q, se da li' in poi non e' cambiata."""
        espressione, nomi = stato.condizioni.get(nome, (None, ()))
        x = espressione.args[0] if isinstance(espressione, ast.Call) and espressione.args else None
        if isinstance(x, ast.Name) and self.ferma(x.id) and self.ferma(nome) and dict(nomi).get(x.id, IGNOTO) == stato.nomi.get(x.id):
            return x.id
        return None

    def dentro_di(self, a, prova: Prova, stato: Stato) -> None:
        """Il controllo della cartella vale per il percorso risolto `a` e per quello da cui e' stato risolto."""
        if not (isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and a[0].risolto):
            return
        stato.prova(a, prova)
        if a[0].da is not None and prova not in stato.fatti.get(a[0].da, ()):
            stato.fatti[a[0].da] = (*stato.fatti.get(a[0].da, ()), prova)

    def testo_di(self, e: ast.AST) -> str:
        """Come l'espressione e' scritta nel codice (per le note)."""
        return ast.unparse(e)[:60]

    def affidabile(self, v: Valore) -> bool:
        """Una cartella o un sito che chi sta fuori non sceglie."""
        return all(isinstance(a, tuple) and all(isinstance(p, str) or any(x.come in (*INERTI, "programma") for x in p.prove)
                                                for p in a) for a in v)

    def prova_su(self, e: ast.expr, p: Prova, stato: Stato) -> None:
        """Il controllo superato dice `p` di questa espressione."""
        e = self._cosa_si_controlla(e, p)
        v = self.val(e, stato)
        if isinstance(e, (ast.Attribute, ast.Name)) and self.lib.parte_di_indirizzo(v) and p.come == "elenco":
            if p.simboli != "vuoto":   # un indirizzo senza sito puo' essere `javascript:...`
                self._sito_controllato(e, v, p, stato)
            return
        if len(v) == 1:
            stato.prova(next(iter(v)), p)
        if isinstance(e, ast.Name) and e.id in stato.nomi:
            stato.nomi[e.id] = frozenset(_con_prova(a, p) for a in v)
        elif isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and e.func.attr == "get" \
                and len(liberi := [a for a in v if testo_scritto(a) is None]) == 1:
            stato.prova(liberi[0], p)  # request.args.get("o", "nome"): il valore arrivato, se e' arrivato

    def _cosa_si_controlla(self, e: ast.expr, p: Prova) -> ast.expr:
        """`str(x.strip().lower())`, `(x := ...)`: il controllo parla di x."""
        while isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute) and not e.args \
                and e.func.attr in self.lib.MAIUSCOLE_E_SPAZI and p.come != "senza":
            e = e.func.value
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Name) and e.func.id == self.lib.TESTO and len(e.args) == 1:
            e = e.args[0]
        return e.target if isinstance(e, ast.NamedExpr) else e

    def _sito_controllato(self, e: ast.expr, v: Valore, p: Prova, stato: Stato) -> None:
        """urlparse(u).hostname in SITI: u va su un sito dell'elenco. `e`: l'espressione controllata."""
        e = e.value if isinstance(e, ast.Attribute) else e
        a = next(iter(v)) if len(v) == 1 else None
        if not isinstance(a, Oggetto) or a.tipo not in SITO:
            return
        for tipo in {a.tipo, "hostname"} if a.tipo != "origin" else {a.tipo}:
            for pezzo in pezzo_di_indirizzo("sito-di", tipo, a.dati) or ():
                stato.prova(pezzo, p)
        for m in p.motivi if isinstance(a.dati, frozenset) else ():
            nuova = Prova("host", (Motivo(M_("sito dell'indirizzo {cosa}", cosa=m.testo), m.file, m.riga),))
            if len(a.dati) == 1:
                stato.prova(next(iter(a.dati)), nuova)
            if isinstance(e, ast.Name):
                self._indirizzo_controllato(e.id, a.dati, nuova, stato)

    def _indirizzo_controllato(self, nome: str, dati: Valore, nuova: Prova, stato: Stato) -> None:
        """La variabile che tiene l'indirizzo scomposto, e quella da cui viene."""
        if len(dati) > 1 and (q := self._da_cui_viene(nome, stato)) is not None:
            stato.nomi[q] = frozenset(_con_prova(x, nuova) for x in stato.nomi[q])
        if [x.tipo for x in stato.nomi.get(nome, ()) if isinstance(x, Oggetto)] == ["indirizzo"]:
            stato.nomi[nome] = frozenset({Oggetto("indirizzo", frozenset(_con_prova(x, nuova) for x in dati))})

    def _raffina_chiamata(self, e: ast.Call, stato: Stato, vero: bool) -> Stato | None:
        nome = self.nome_pieno(e.func, stato)
        if nome == self.lib.VERO_O_FALSO and len(e.args) == 1:
            return self.raffina(e.args[0], stato, vero)
        fn = self._funzione_chiamata(e, nome, stato)
        if fn is not None:
            return self._raffina_del_progetto(fn, e, stato, vero)
        (self.lib.controlla if vero else self.lib.smentita)(self, e, nome or "", stato)
        return stato

    def _raffina_del_progetto(self, fn: Function, e: ast.Call, stato: Stato, vero: bool) -> Stato | None:
        """Una funzione del progetto che risponde si' o no: cosa prova la risposta."""
        if not self._eseguita(fn, e):
            return stato
        c = self.tutto.chiama(self, fn, e, stato)
        return self.secondo_la_risposta(c, stato, vero, e) if c is not None else stato

    def secondo_la_risposta(self, c: Cammino, stato: Stato, vero: bool, e: ast.Call | None = None) -> Stato:
        """Cio' che si sa quando la funzione percorsa da `c` ha risposto cosi'."""
        fini = [c.raffina(espr, st.copia(), vero) if espr is not None else (None if vero else st)
                for espr, _, st in c.ritorni]
        if c.finita is not None and not vero:
            fini.append(c.finita)
        insieme = unisci_stati(fini)
        if insieme is None:
            return stato
        self._riporta(c, e, insieme, stato)
        return self._porta_i_fatti(insieme, stato)

    def _riporta(self, c: Cammino, e: ast.Call | None, fine: Stato, stato: Stato) -> None:
        """`o = request.args.get("o", "nome")` e `if not valida(o)`: cio' che la funzione ha provato del suo parametro vale
        per la variabile che le e' stata data, anche quando il valore poteva essere piu' d'uno."""
        if e is None or c.funzione is None or any(isinstance(x, ast.Starred) for x in e.args):
            return
        a = c.funzione.node.args
        nomi = [x.arg for x in (*a.posonlyargs, *a.args)]
        if c.funzione.cls and nomi and not any(_dotted(d) == "staticmethod" for d in c.funzione.node.decorator_list):
            nomi.pop(0)
        for nome, x in (*zip(nomi, e.args, strict=False), *((k.arg, k.value) for k in e.keywords)):
            vecchio = stato.nomi.get(x.id) if isinstance(x, ast.Name) else None
            if vecchio is None or len(vecchio) < 2 or c.legami.get(nome) != 1 or nome in c.cambiate_dentro:
                continue
            nuovo = fine.visto(fine.nomi.get(nome, IGNOTO))
            if all(isinstance(v, tuple) for v in (*vecchio, *nuovo)) and nuovo != IGNOTO:
                stato.nomi[x.id] = nuovo

    def _porta_i_fatti(self, da: Stato, stato: Stato) -> Stato:
        for k, prove in da.fatti.items():
            stato.fatti[k] = (*stato.fatti.get(k, ()), *(p for p in prove if p not in stato.fatti.get(k, ())))
        return stato

    def ogni_elemento(self, g: ast.expr, stato: Stato, vero: bool) -> None:
        """`all(c in AMMESSI for c in x)`, `not any(c not in AMMESSI for c in x)`: cosa si prova di ogni elemento."""
        if not isinstance(g, (ast.GeneratorExp, ast.ListComp)) or len(g.generators) != 1 or g.generators[0].ifs \
                or not isinstance(g.generators[0].target, ast.Name):
            return
        giro = g.generators[0]
        simboli = self.lib.caratteri_ammessi(self, g.elt, giro.target.id, stato, vero)
        if simboli is not None:
            speciali = "".join(sorted({c for c in simboli if not c.isalnum()}))
            m = self.perche(g, M_("controllato lettera per lettera: passano solo lettere, cifre e «{simboli}»", simboli=speciali)
                            if speciali else M_("controllato lettera per lettera: passano solo lettere e cifre"))
            self.prova_su(giro.iter, Prova("caratteri", (m,), speciali), stato)
        dentro = stato.copia()
        chi = ("nato", next(_numeri))
        dentro.nomi[giro.target.id] = dato(chi)
        dopo = self.raffina(g.elt, dentro, vero)
        prove = [] if dopo is None else [p for a in dopo.visto(dopo.nomi[giro.target.id]) for p in a[0].prove
                                         if isinstance(a, tuple) and len(a) == 1]
        for p in prove:
            if p.come != "senza":
                self.prova_su(giro.iter, Prova("elementi", p.motivi, interne=(p,)), stato)
        formule.tutti_ammessi(self, giro.iter, prove, stato)

    def trovato(self, e: ast.Call, stato: Stato) -> None:
        """`next((x for x in ELENCO if x == q), None)` ha trovato qualcosa: il controllo dell'`if` e' passato."""
        g = e.args[0]
        if not isinstance(g, (ast.GeneratorExp, ast.ListComp)) or len(g.generators) != 1:
            return
        giro = g.generators[0]
        inizio = stato.copia()
        self.assegna(giro.target, self._fresco(elementi_di(self.val(giro.iter, stato))), inizio)
        dentro: Stato | None = inizio
        for test in giro.ifs:
            dentro = self.raffina(test, dentro, True) if dentro is not None else None
        if dentro is not None:
            suoi = {n.id for n in ast.walk(giro.target) if isinstance(n, ast.Name)}
            stato.nomi.update({n: v for n, v in dentro.nomi.items() if n in stato.nomi and n not in suoi})
            self._porta_i_fatti(dentro, stato)

    # -------------------------------------------------------------- espressioni
    def annota(self, e: ast.AST, v: Valore) -> None:
        if self.registra:
            self.tutto.registro.setdefault(id(e), set()).add(v)

    def val(self, e: ast.expr | None, stato: Stato) -> Valore:
        """Il valore di un'espressione, con le prove che si hanno in quel punto."""
        if e is None:
            return IGNOTO
        self.tutto.un_passo()
        fa = self.espressioni.get(type(e))
        v = stato.visto(fa(self, e, stato)) if fa else self._e_ignota(e, stato)
        self.annota(e, v)
        return v

    def _e_ignota(self, e: ast.expr, stato: Stato) -> Valore:
        for x in ast.iter_child_nodes(e):
            if isinstance(x, ast.expr):
                self.val(x, stato)
        return self.nuovo()

    def _e_costante(self, e: ast.Constant, stato: Stato) -> Valore:
        if isinstance(e.value, bytes):
            return scritto(e.value.decode("latin-1"))
        return scritto(str(e.value))

    def _e_nome(self, e: ast.Name, stato: Stato) -> Valore:
        if e.id in self.cambiate_dentro:
            return IGNOTO  # una funzione qui dentro la puo' cambiare in qualunque momento
        if e.id in stato.nomi:
            return stato.nomi[e.id]
        locale = self.funzione is not None and self.legami.get(e.id) and f"{self.ambito}.{e.id}" not in self.definite \
            and not self.tutto.solo_importato(self.funzione.node, e.id)
        if locale or (self.tutto.legato_fuori(self.funzione, e.id) and not self._annidata(e.id)):
            return IGNOTO  # di una funzione, non ancora assegnata su questa strada (o cambiata da altri)
        pieno = self.nome_pieno(e, stato)
        if self.tutto.funzione(pieno) is not None:
            return frozenset({Oggetto("funzione", pieno)})
        return self.lib.oggetto(self, pieno or "", e) or self.tutto.valore_di_modulo(self.modulo, e.id)

    def _e_attributo(self, e: ast.Attribute, stato: Stato) -> Valore:
        pieno = self.nome_pieno(e, stato)
        if pieno is not None:
            noto = self.lib.oggetto(self, pieno, e) or self.tutto.valore_pieno(pieno)
            if noto is not None:
                return noto
        base = self.val(e.value, stato)
        return self.lib.attributo(self, e, base, stato)

    def _e_unito(self, e: ast.JoinedStr, stato: Stato) -> Valore:
        return concatena(*(self.val(x, stato) for x in e.values)) if e.values else scritto("")

    def _e_formattato(self, e: ast.FormattedValue, stato: Stato) -> Valore:
        v = self.val(e.value, stato)
        if e.conversion == 114:  # !r
            return conserva(v, ()) if all(isinstance(a, tuple) for a in v) else self.nuovo()
        pezzi = e.format_spec.values if isinstance(e.format_spec, ast.JoinedStr) else []
        if any(not self.lib.numerico(a) for x in pezzi if not isinstance(x, ast.Constant) for a in self.val(x, stato)):
            return self.nuovo()   # `f"{n:{w}}"`: chi sceglie w sceglie anche con cosa riempire
        return self.lib.con_formato(self, v, "".join(str(x.value) for x in pezzi if isinstance(x, ast.Constant)), e)

    def _e_operazione(self, e: ast.BinOp, stato: Stato) -> Valore:
        if isinstance(e.op, ast.Mod) and testi(self.val(e.left, stato)) is not None:
            return self.lib.percento(self, e, stato)
        a, b = self.val(e.left, stato), self.val(e.right, stato)
        if isinstance(e.op, ast.Add):
            if all(isinstance(x, Elenco) for x in (*a, *b)):
                return frozenset({Elenco(unione([x.elementi for x in (*a, *b)]))})
            return concatena(a, b)
        if isinstance(e.op, ast.Div) and not all(self.lib.numerico(x) for x in (*a, *b)):
            return concatena(a, scritto(GIUNTO), b)
        if isinstance(e.op, ast.Mult) and (testi(a) is not None or testi(b) is not None or _liste_scritte(a)):
            return a if _liste_scritte(a) else provato("scritto") if testi(a) is not None else self.nuovo()
        if all(self.lib.numerico(x) for x in (*a, *b)):
            return provato("numero", *(m for x in (*a, *b) for p in x if isinstance(p, Dato) for q in p.prove[:1] for m in q.motivi))
        return self.nuovo()

    def _e_oppure(self, e: ast.BoolOp, stato: Stato) -> Valore:
        """`x or "nome"`: uno qualunque dei pezzi; gli ultimi si leggono solo se i primi erano falsi (o veri)."""
        valori, resto = [], stato.copia()
        for x in e.values:
            v = self.val(x, resto)
            valori.append(v)
            avanti = self.raffina(x, resto, isinstance(e.op, ast.And))
            if avanti is None:
                break
            resto = avanti
        return unione(valori)

    def _e_se(self, e: ast.IfExp, stato: Stato) -> Valore:
        si, no = self.raffina(e.test, stato.copia(), True), self.raffina(e.test, stato.copia(), False)
        return unione([s.visto(self.val(x, s)) for x, s in ((e.body, si), (e.orelse, no)) if s is not None])

    def _e_risposta(self, e, stato: Stato) -> Valore:  # confronti e `not x`: vero o falso
        for x in ast.iter_child_nodes(e):
            if isinstance(x, ast.expr):
                self.val(x, stato)
        if isinstance(e, ast.UnaryOp) and not isinstance(e.op, ast.Not):
            v = self.val(e.operand, stato)
            return v if all(self.lib.numerico(a) for a in v) else self.nuovo()
        return scritto("True")

    def _e_assegnata(self, e: ast.NamedExpr, stato: Stato) -> Valore:
        v = self.val(e.value, stato)
        self.assegna(e.target, v, stato, e.value)
        return v

    def _e_elemento(self, e: ast.Subscript, stato: Stato) -> Valore:
        base = self.val(e.value, stato)
        if isinstance(e.slice, ast.Slice):
            for x in (e.slice.lower, e.slice.upper, e.slice.step):
                if x is not None:
                    self.val(x, stato)
            return self._fetta(e.slice, base, stato) if all(isinstance(a, tuple) for a in base) else base
        return self.lib.elemento(self, e, base, self.val(e.slice, stato), stato)

    def _fetta(self, s: ast.Slice, base: Valore, stato: Stato) -> Valore:
        """`grezzo[32:]`: lo stesso pezzo ogni volta che si legge, se i numeri sono scritti nel codice."""
        v = conserva(base, ("caratteri", "nome", "html"))
        a, b = next(iter(base)), next(iter(v))
        estremi = [self._estremo(x, stato) for x in (s.lower, s.upper, s.step)]
        if len(base) != 1 or len(a) != 1 or not isinstance(a[0], Dato) or a[0].chi is None or None in estremi:
            return v
        return frozenset({(replace(b[0], chi=("fetta", a[0].chi, *estremi)),)})

    def _estremo(self, e: ast.expr | None, stato: Stato) -> str | None:
        """Il numero di una fetta com'e' scritto; vuoto se manca, None se non si conosce."""
        if e is None:
            return ""
        meno = isinstance(e, ast.UnaryOp) and isinstance(e.op, ast.USub)
        noti = testi(self.val(e.operand if isinstance(e, ast.UnaryOp) and meno else e, stato)) or []
        return ("-" if meno else "") + noti[0] if len(noti) == 1 else None

    def _e_lista(self, e, stato: Stato) -> Valore:
        valori = []
        for x in e.elts:
            v = self.val(x.value if isinstance(x, ast.Starred) else x, stato)
            valori.append(elementi_di(v) if isinstance(x, ast.Starred) else v)
        if isinstance(e, ast.Tuple) and valori and not any(isinstance(x, ast.Starred) for x in e.elts) \
                and any(testi(v) is None for v in valori):
            return frozenset({Oggetto("tupla", tuple(valori))})
        return frozenset({Elenco(unione(valori) if valori else frozenset())})

    def _e_dizionario(self, e: ast.Dict, stato: Stato) -> Valore:
        valori = [self.val(x, stato) for x in e.values]
        if any(k is None for k in e.keys):
            for k in e.keys:
                self.val(k, stato)
            return frozenset({Elenco(IGNOTO, IGNOTO)})
        chiavi = [self.val(k, stato) for k in e.keys]
        nomi = [testi(k) for k in chiavi]
        campi = tuple((n[0], v) for n, v in zip(nomi, valori, strict=True) if n) if all(n and len(n) == 1 for n in nomi) else ()
        return frozenset({Elenco(unione(valori) if valori else frozenset(), unione(chiavi) if chiavi else frozenset(), campi)})

    def _e_comprensione(self, e, stato: Stato) -> Valore:
        dentro: Stato | None = stato.copia()
        for g in e.generators:
            if dentro is None:
                return frozenset({Elenco(frozenset())})
            self.assegna(g.target, self._fresco(elementi_di(self.val(g.iter, dentro))), dentro)
            for test in g.ifs:
                dentro = self.raffina(test, dentro, True) if dentro is not None else None
        if dentro is None:
            return frozenset({Elenco(frozenset())})
        if isinstance(e, ast.DictComp):
            k, v = self.val(e.key, dentro), self.val(e.value, dentro)
            return frozenset({Elenco(anonimo(dentro.visto(v)), anonimo(dentro.visto(k)))})
        return frozenset({Elenco(anonimo(dentro.visto(self.val(e.elt, dentro))))})

    def _e_produce(self, e, stato: Stato) -> Valore:
        self.genera = True
        self.val(e.value, stato)
        return IGNOTO

    def _e_dentro(self, e, stato: Stato) -> Valore:  # await x, *x
        if isinstance(e, ast.Await):
            self.attese.add(id(e.value))
        return self.val(e.value, stato)

    def _eseguita(self, fn: Function | None, e: ast.Call) -> bool:
        """Una funzione asincrona chiamata senza `await`, o una con `yield`, non ha ancora controllato niente, e la sua
        risposta (una promessa, un generatore) vale sempre vero."""
        return not self.tutto.produce(fn) and (not isinstance(getattr(fn, "node", None), ast.AsyncFunctionDef) or id(e) in self.attese)

    def _e_funzione(self, e: ast.Lambda, stato: Stato) -> Valore:
        return IGNOTO

    # -------------------------------------------------------------- chiamate
    def _metodo(self, e: ast.Call, stato: Stato) -> Function | None:
        """Il metodo di un oggetto di una classe del progetto."""
        if not isinstance(e.func, ast.Attribute):
            return None
        base = self.val(e.func.value, stato)
        if len(base) != 1 or not isinstance(o := next(iter(base)), Oggetto) or o.tipo != "istanza":
            return None
        return self.tutto.metodo(str(o.dati), e.func.attr)

    def _e_chiamata(self, e: ast.Call, stato: Stato) -> Valore:
        nome = self.nome_pieno(e.func, stato)
        fn = self._funzione_chiamata(e, nome, stato)
        v = self._del_progetto(fn, e, stato) if fn is not None else self.lib.chiama(self, e, nome or "", stato)
        if isinstance(e.func, ast.Attribute) and isinstance(e.func.value, ast.Name) and e.func.attr in ("update", "setdefault", "setlist", "appendlist") \
                and any(isinstance(a, Oggetto) and a.tipo in (RICHIESTA, "campi") for a in stato.nomi.get(e.func.value.id, ())):
            stato.nomi[e.func.value.id] = IGNOTO   # `dati.update(altro)`: non sono piu' quelli arrivati
        for x in (*e.args, *(k.value for k in e.keywords), *([e.func.value] if isinstance(e.func, ast.Attribute) else [])):
            self._lascia(x, stato)
        return v

    def _funzione_chiamata(self, e: ast.Call, nome: str | None, stato: Stato) -> Function | None:
        """La funzione del progetto che la chiamata esegue, se si sa quale."""
        fn = self.tutto.funzione(nome) or self._metodo(e, stato)
        if fn is None and isinstance(e.func, ast.Name) and (nome is None or e.func.id not in self.modulo.imports):
            valori = self.val(e.func, stato)   # anche `colonna = in_elenco(COLONNE)`: la funzione restituita da un'altra
            for a in valori:
                if isinstance(a, Oggetto) and a.tipo == "funzione" and len(valori) == 1:
                    if a.dati in self.cattura:  # la funzione avvolta da un decoratore: qui viene chiamata davvero
                        self.cattura[str(a.dati)].append((e, {}, stato.copia()))
                    fn = self.tutto.funzione(str(a.dati))
        return fn

    def _del_progetto(self, fn: Function, e: ast.Call, stato: Stato) -> Valore:
        c = self.tutto.chiama(self, fn, e, stato)
        for x in (*e.args, *(k.value for k in e.keywords)):  # una lista passata a una funzione puo' cambiare
            if isinstance(x, ast.Name) and _mutabile(stato.nomi.get(x.id, IGNOTO)):
                stato.nomi[x.id] = IGNOTO
        if c is None or not self._eseguita(fn, e):
            return self.nuovo()
        fini = [st for _, _, st in c.ritorni] + ([c.finita] if c.finita is not None else [])
        insieme = unisci_stati(fini)
        if insieme is None:
            return self.nuovo()  # non torna mai: il resto non si raggiunge
        self._riporta(c, e, insieme, stato)
        self._porta_i_fatti(insieme, stato)
        valori = [v for _, v, _ in c.ritorni] + ([scritto("None")] if c.finita is not None else [])
        if len(valori) > 1 and any(isinstance(a, Oggetto) and a.tipo == "tupla" for v in valori for a in v):
            valori = [c.in_tupla(espr, v, st) for espr, v, st in c.ritorni]   # `return False, "errore"` e `return True, nome`
        return IGNOTO if c.genera else unione(valori)


    def in_tupla(self, e: ast.expr | None, v: Valore, stato: Stato) -> Valore:
        if not isinstance(e, ast.Tuple) or any(isinstance(x, ast.Starred) for x in e.elts):
            return v
        return frozenset({Oggetto("tupla", tuple(stato.visto(self.val(x, stato)) for x in e.elts))})


def _dimentica(s: Stato, prima: Stato) -> Stato:
    """Alla fine di un giro: i valori tengono le prove, ma quelli cambiati nel giro non si riconoscono piu' in quello dopo."""
    return Stato({n: v if prima.nomi.get(n) == v else anonimo(s.visto(v)) for n, v in s.nomi.items()},
                 {k: v for k, v in s.fatti.items()}, {})


def _con_prova(a, p: Prova):
    """Una variante di una variabile controllata: la prova vale per tutto il testo che contiene."""
    if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato):
        return a if p in a[0].prove else (replace(a[0], prove=(*a[0].prove, p)),)
    if isinstance(a, tuple) and testo_scritto(a) is None and p.come in (*INERTI, "caratteri"):
        return (Dato(None, (p,)),)
    if isinstance(a, Elenco) and p.come == "elementi":
        return replace(a, elementi=frozenset(_con_prova(x, q) for x in a.elementi for q in p.interne[:1]), campi=())
    return a


def con_il_vuoto(ammessi: Valore) -> str:
    """Il segno delle prove di un elenco che ammette anche il testo vuoto o None."""
    return "vuoto" if {"", "None"} & set(testi(ammessi) or ()) else ""


def _voci(a: Elenco) -> Valore:
    """Cio' con cui `x in elenco` confronta: le chiavi di un dizionario, gli elementi degli altri."""
    return a.elementi if a.chiavi is None else a.chiavi


def _mutabile(v: Valore) -> bool:
    return any(isinstance(a, Elenco) for a in v)


def _liste_scritte(v: Valore) -> bool:
    return all(isinstance(a, Elenco) and testi(a.elementi) is not None for a in v)


def _e_none(e: ast.expr) -> bool:
    return isinstance(e, ast.Constant) and e.value is None


def _testi_del_caso(p: ast.pattern) -> list | None:
    """I valori di `case "a" | "b"`, se sono tutti scritti nel codice."""
    if isinstance(p, ast.MatchValue) and isinstance(p.value, ast.Constant):
        return [p.value.value]
    if isinstance(p, ast.MatchOr):
        parti = [_testi_del_caso(x) for x in p.patterns]
        return None if any(x is None for x in parti) else [y for x in parti for y in x or ()]
    if isinstance(p, ast.MatchAs) and p.pattern is not None:
        return _testi_del_caso(p.pattern)
    return None


_ISTRUZIONI = {
    ast.FunctionDef: Cammino._i_funzione, ast.AsyncFunctionDef: Cammino._i_funzione, ast.ClassDef: Cammino._i_classe,
    ast.Assign: Cammino._i_assegna, ast.AnnAssign: Cammino._i_assegna_tipo, ast.AugAssign: Cammino._i_aumenta,
    ast.Return: Cammino._i_ritorna, ast.Raise: Cammino._i_solleva, ast.Break: Cammino._i_esci,
    ast.Continue: Cammino._i_prosegui, ast.If: Cammino._i_se, ast.For: Cammino._i_ciclo, ast.AsyncFor: Cammino._i_ciclo,
    ast.While: Cammino._i_ciclo, ast.With: Cammino._i_con, ast.AsyncWith: Cammino._i_con, ast.Try: Cammino._i_prova,
    ast.TryStar: Cammino._i_prova, ast.Match: Cammino._i_scegli, ast.Delete: Cammino._i_togli,
    ast.Expr: Cammino._i_espressione, ast.Assert: Cammino._i_verifica,
}
_ESPRESSIONI = {
    ast.Constant: Cammino._e_costante, ast.Name: Cammino._e_nome, ast.Attribute: Cammino._e_attributo,
    ast.JoinedStr: Cammino._e_unito, ast.FormattedValue: Cammino._e_formattato, ast.BinOp: Cammino._e_operazione,
    ast.BoolOp: Cammino._e_oppure, ast.IfExp: Cammino._e_se, ast.Compare: Cammino._e_risposta,
    ast.UnaryOp: Cammino._e_risposta, ast.NamedExpr: Cammino._e_assegnata, ast.Subscript: Cammino._e_elemento,
    ast.List: Cammino._e_lista, ast.Tuple: Cammino._e_lista, ast.Set: Cammino._e_lista, ast.Dict: Cammino._e_dizionario,
    ast.ListComp: Cammino._e_comprensione, ast.SetComp: Cammino._e_comprensione,
    ast.GeneratorExp: Cammino._e_comprensione, ast.DictComp: Cammino._e_comprensione, ast.Yield: Cammino._e_produce,
    ast.YieldFrom: Cammino._e_produce, ast.Await: Cammino._e_dentro, ast.Starred: Cammino._e_dentro,
    ast.Lambda: Cammino._e_funzione, ast.Call: Cammino._e_chiamata,
}

Cammino.istruzioni = _ISTRUZIONI
Cammino.espressioni = _ESPRESSIONI
