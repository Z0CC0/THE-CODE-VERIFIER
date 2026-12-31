"""Le prove sul codice Python: di un'operazione segnalata si guarda se il dato e' gia' stato reso sicuro, e come.

Si parte dalla funzione che contiene l'operazione e la si percorre una volta (cammino.py) con cio' che si sa dei suoi
parametri: i controlli della rotta, dei decoratori, di before_request, delle dipendenze, dei modelli, o cio' che le
passano TUTTI quelli che la chiamano. L'operazione e' a posto solo se ogni pezzo che ci arriva e' provato."""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Iterable
from itertools import product

from tcv.context import ProjectContext
from tcv.lingua import M_, Testo
from tcv.prove import libreria, moduli, operazioni
from tcv.prove.cambiamenti import Cambiamenti
from tcv.prove.cammino import MAX_CHIAMATE, RICHIESTA, Cammino, TroppoLungo
from tcv.prove.dominio import (
    IGNOTO,
    Dato,
    Elenco,
    Motivo,
    Oggetto,
    Prova,
    Stato,
    Valore,
    anonimo,
    dato,
    prova_da_modello,
    provato,
    spiega,
    testi,
    unione,
    unisci_stati,
)
from tcv.tools.flow import Analysis, _importati, _modulo
from tcv.tools.flow_base import Class, Function, Module, _decorated, _dotted

Regione = tuple[int, int | None, int, int | None]   # riga, colonna, riga finale, colonna finale (da 1; None: tutta)

MAX_PASSI = 60_000       # espressioni guardate per un risultato
MAX_IN_TUTTO = 2_000_000  # e per tutti i risultati di un progetto: poi i risultati restano come sono
MAX_CHIAMANTI = 12
MAX_SCELTE = 3
MAX_VOLTE = 6
MAX_CATENA = 3
METODI_ROTTA = {"route", "get", "post", "put", "patch", "delete", "websocket", "api_route", "head", "options"}
DECORATORI_NOTI = {"staticmethod", "classmethod", "functools.lru_cache", "functools.cache", "functools.wraps",
                   "typing.override", "typing.no_type_check", "abc.abstractmethod", "contextlib.contextmanager"}
_CRESCE = r"\s*(?:\.(?:append|add|update|extend|insert|setdefault|appendleft)\s*\(|\[[^\]\n]*\]\s*[+|]?=(?!=)|[|+]=)"
_GLOBALI = re.compile(r"\bglobals\(\)\s*(?:\.update|\[\s*(?![\s\"']))|setattr\(\s*sys\.modules")
_TIPI_NUMERO = {"int", "float", "bool", "Decimal", "UUID", "UUID4", "UUID1", "date", "datetime", "time", "timedelta",
                "PositiveInt", "NonNegativeInt", "NegativeInt", "NonPositiveInt", "PositiveFloat", "NonNegativeFloat",
                "StrictInt", "StrictFloat", "StrictBool", "conint", "confloat", "condecimal", "PastDate", "FutureDate",
                "IPv4Address"}
_CAMPI_NUMERO = {"Int", "Integer", "Float", "Decimal", "Boolean", "Bool", "UUID", "Date", "DateTime", "Time", "TimeDelta",
                 "AwareDateTime", "NaiveDateTime", "IPv4"}


def chi_importa(sorgenti: dict[str, str]) -> dict[str, set[str]]:
    """file -> i file del progetto che importa."""
    per_nome: dict[str, set[str]] = {}
    for rel in sorgenti:
        parti = _modulo(rel)[0].split(".")
        for i in range(len(parti)):
            per_nome.setdefault(".".join(parti[i:]), set()).add(rel)
    return {rel: {f for n in _importati(rel, t) for f in per_nome.get(n, ())} - {rel} for rel, t in sorgenti.items()}


def da_leggere(sorgenti: dict[str, str], scelti: Iterable[str], importa: dict[str, set[str]]) -> dict[str, str]:
    """I file segnalati, quelli che importano (e cosi' via) e quelli che importano loro."""
    presi = {f for f in scelti if f in sorgenti}
    for _ in range(2):  # chi li chiama, e chi chiama loro
        presi |= {rel for rel, quali in importa.items() if quali & presi}
    da_fare = list(presi)
    while da_fare:
        for f in importa[da_fare.pop()] - presi:
            presi.add(f)
            da_fare.append(f)
    return {f: sorgenti[f] for f in sorted(presi)}


class Tutte(dict):
    """Le chiamate viste, per funzione: di ogni funzione, anche se nessuno l'ha chiesta prima."""
    tutte = True

    def __contains__(self, _: object) -> bool:
        return True

    def __missing__(self, nome: str) -> list:
        self[nome] = nuova = []
        return nuova


class ProvePython:
    PERCORSO = Cammino
    lib = libreria
    TIPI = operazioni.TIPI

    def __init__(self, sorgenti: dict[str, str], scelti: Iterable[str] | None = None, analisi: Analysis | None = None):
        self.sorgenti = sorgenti
        self._importa: dict[str, set[str]] | None = None
        self._vicini: dict[str, set[str]] = {}
        self._a_sorpresa: set[str] | None = None
        self._con_setattr: set[str] | None = None
        self.an = analisi or Analysis(sorgenti if scelti is None else da_leggere(sorgenti, scelti, self.importa()))
        self.chi_chiama = False  # si seguono anche le funzioni che chiamano quella dell'operazione?
        self._registri: dict[bool, dict[int, set[Valore]]] = {False: {}, True: {}}
        self.registro = self._registri[False]
        self.per_file = {m.path: m for m in self.an.modules.values()}
        self._passi = self._in_tutto = 0
        self._legami: dict[int, Counter] = {}
        self._importati_li: dict[int, set[str]] = {}
        self._campi_scritti: dict[int, set[str]] = {}
        self._cambiate_dentro: dict[int, set[str]] = {}
        self._valori: dict[tuple[str, str], Valore | None] = {}
        self._attributi: dict[tuple[str, str, bool], Valore] = {}
        self._percorse: dict[tuple[str, bool], bool] = {}
        self._avviano: dict[str, bool] = {}   # le funzioni che creano il server, chiamate da chi avvia il programma
        self._nati: dict[int, tuple[ast.Call, dict[str, Valore], Stato]] = {}   # `archivio = Archivio(cartella)`, li' dentro
        self._definite: dict[str, Stato] = {}
        self._in_corso: list[str] = []
        self._catena = 0  # quanti "chi chiama chi" si stanno seguendo
        self._viste: dict[tuple[str, int], dict[str, list]] = {}
        self._chiamate: dict[tuple, Cammino] = {}
        self._cambiati: dict[tuple[str, str, int], bool] = {}
        self.cambiamenti = Cambiamenti(self)
        self._nascosti: dict[str, bool] = {}
        self._producono: dict[str, bool] = {}
        self._metodi: dict[tuple[str, str], Function | None] = {}
        self._righe: dict[tuple[str, str], list[str]] = {}
        self._citate: dict[str, list[tuple[Module, ast.Call]]] = {}
        self._ripetute = self._funzioni_ripetute()

    # ------------------------------------------------------------- chi vede chi
    IMPORTA_A_SORPRESA = re.compile(r"\bimportlib\b|__import__")

    def _chi_importa(self) -> dict[str, set[str]]:
        return chi_importa(self.sorgenti)

    def importa(self) -> dict[str, set[str]]:
        if self._importa is None:
            self._importa = self._chi_importa()
        return self._importa

    def vicini(self, mod: Module) -> set[str]:
        """I file che possono toccare le cose di quel modulo: chi lo importa, anche passando da altri, e cio' che questi
        importano. In un progetto con tante parti separate lo stesso nome altrove e' un'altra cosa."""
        if mod.path not in self._vicini:
            if self._a_sorpresa is None:
                self._a_sorpresa = {rel for rel, t in self.sorgenti.items() if self.IMPORTA_A_SORPRESA.search(t)}
            presi = {mod.path, *self._a_sorpresa}
            while nuovi := {rel for rel, quali in self.importa().items() if rel not in presi and quali & presi}:
                presi |= nuovi
            da_fare = list(presi)
            while da_fare:
                nuovi = self.importa().get(da_fare.pop(), set()) - presi
                presi |= nuovi
                da_fare += nuovi
            self._vicini[mod.path] = presi
        return self._vicini[mod.path]

    # ------------------------------------------------------------- la domanda
    def motivo(self, file: str, tipo: str, regione: Regione) -> Testo | None:
        """Perche' l'operazione di quel tipo in quel punto e' gia' sicura (quale controllo, a quale riga), o None."""
        modulo = self.per_file.get(file)
        if modulo is None:
            return None
        radice = self._radice(modulo, regione[0])
        for chi_chiama in (False, True):  # quasi sempre basta la funzione; seguire chi la chiama costa di piu'
            self._passi, self.chi_chiama = 0, chi_chiama
            self.registro = self._registri[chi_chiama]
            try:
                trovati = self.motivi_di(modulo, radice, tipo, regione) if self._percorri(radice, modulo) else None
            except (TroppoLungo, RecursionError):
                continue
            if trovati is not None:
                return spiega(tipo, trovati, file, regione[0])
        return None

    def motivi_di(self, modulo: Module, radice: Function | None, tipo: str, regione: Regione) -> tuple[Motivo, ...] | None:
        return operazioni.motivi(self, modulo, radice.node if radice else modulo.tree, tipo, regione)

    def gia_al_sicuro(self, chiamata: ast.Call, nome: str, modulo: Module, cammino: Cammino) -> Motivo | None:
        """Un motivo che vale per tutta la chiamata, qualunque dato le arrivi (vedi operazioni_js.si_collega_controllando)."""
        return None

    def un_passo(self) -> None:
        self._passi += 1
        self._in_tutto += 1
        if self._passi > MAX_PASSI or self._in_tutto > MAX_IN_TUTTO:
            raise TroppoLungo

    def _radice(self, modulo: Module, riga: int) -> Function | None:
        """La funzione piu' esterna che contiene la riga."""
        for f in self.an.functions.values():
            if f.module is modulo and f.outer is None and _inizio(f.node) <= riga <= (f.node.end_lineno or 0):
                return f
        return None

    def _percorri(self, radice: Function | None, modulo: Module) -> bool:
        nome = (radice.qual if radice else f"<modulo> {modulo.name}", self.chi_chiama)
        if nome not in self._percorse:
            self._percorse[nome] = False
            if radice is None:
                c = self.PERCORSO(self, modulo, None, registra=True)
                c.blocco(modulo.tree.body, Stato())
            elif radice.qual not in self._ripetute:
                self.cammina(radice, Stato(), registra=True)
            else:
                return False
            self._percorse[nome] = True
        return self._percorse[nome]

    def cammina(self, fn: Function, fuori: Stato, *, registra: bool = False, cattura: dict | None = None,
                livello: int = 0, di_una_chiamata: bool = False) -> Cammino:
        """Percorre una funzione come parte davvero: chiamata dalla rotta, da altre funzioni o da nessuno che si veda."""
        c = self.PERCORSO(self, fn.module, fn, registra=registra, cattura=cattura, livello=livello)
        c.di_una_chiamata = di_una_chiamata
        if fn.qual in self._in_corso:
            raise TroppoLungo
        self._in_corso.append(fn.qual)
        try:
            stato = self._ingresso(c, fn, fuori)
            c.finita = c.blocco(fn.node.body, stato)
        finally:
            self._in_corso.pop()
        return c

    # ------------------------------------------------------------- nomi
    def legami_di(self, nodo: ast.AST) -> Counter:
        """Quante volte ogni nome viene assegnato in quell'ambito (senza le funzioni dentro)."""
        if id(nodo) not in self._legami:
            self._legami[id(nodo)], self._importati_li[id(nodo)] = _conta_legami(nodo)
        return self._legami[id(nodo)]

    def cambiate_dentro(self, nodo: ast.AST) -> set[str]:
        """Le variabili di quell'ambito che una funzione scritta li' dentro assegna (nonlocal) o cambia (lista.append)."""
        if id(nodo) not in self._cambiate_dentro:
            trovate: set[str] = set()
            for n in ast.walk(nodo) if not isinstance(nodo, ast.Module) else ():
                if isinstance(n, ast.Nonlocal):
                    trovate.update(n.names)
                elif n is not nodo and isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    trovate |= {x for x in self.mutati(n) if not self.legami_di(n).get(x)}
            self._cambiate_dentro[id(nodo)] = trovate
        return self._cambiate_dentro[id(nodo)]

    def mutati(self, nodo: ast.AST) -> set[str]:
        """I nomi degli oggetti a cui quel codice aggiunge, toglie o cambia qualcosa."""
        out: set[str] = set()
        for n in ast.walk(nodo):
            base = None
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in self.lib.MUTANO:
                base = n.func.value
            elif isinstance(n, (ast.Subscript, ast.Attribute)) and isinstance(n.ctx, (ast.Store, ast.Del)):
                base = n.value
            elif isinstance(n, ast.Call):
                base = self.lib.cambia_argomento(n)
            while isinstance(base, (ast.Subscript, ast.Attribute)):
                base = base.value
            if isinstance(base, ast.Name):
                out.add(base.id)
        return out

    def campi_scritti(self, nodo: ast.AST) -> set[str]:
        """I nomi dei campi che la funzione (o una funzione dentro) assegna a qualche oggetto."""
        if id(nodo) not in self._campi_scritti:
            self._campi_scritti[id(nodo)] = {n.attr for n in ast.walk(nodo) if isinstance(n, ast.Attribute)
                                             and isinstance(n.ctx, (ast.Store, ast.Del))}
        return self._campi_scritti[id(nodo)]

    def solo_importato(self, nodo: ast.AST, nome: str) -> bool:
        """In quell'ambito il nome viene da un import e da nient'altro."""
        return self.legami_di(nodo).get(nome) == 1 and nome in self._importati_li[id(nodo)]

    def legato_fuori(self, fn: Function | None, nome: str) -> bool:
        """Il nome e' una variabile di una funzione che contiene questa."""
        while fn is not None and fn.outer:
            fn = self.an.functions.get(fn.outer)
            if fn is not None and self.legami_di(fn.node).get(nome):
                return True
        return False

    def nome_di_modulo(self, mod: Module, testa: str, resto: str) -> str | None:
        legami = self.legami_di(mod.tree)
        coda = f".{resto}" if resto else ""
        if legami.get(testa, 0) > 1:
            return None
        if testa in mod.imports:
            return self.an.canonical(mod.imports[testa] + coda)
        if legami.get(testa):
            return self.an.canonical(f"{mod.name}.{testa}{coda}")
        return f"{testa}{coda}"

    def _funzioni_ripetute(self) -> set[str]:
        """Funzioni definite due volte con lo stesso nome (in un if, in un try): non si sa quale vale."""
        conta: Counter = Counter()
        for mod in self.an.modules.values():
            def visita(corpo, prefisso):
                for n in ast.iter_child_nodes(corpo):
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        conta[f"{prefisso}.{n.name}"] += 1
                        visita(n, f"{prefisso}.{n.name}")
                    elif isinstance(n, (ast.stmt, ast.ExceptHandler, ast.match_case)):
                        visita(n, prefisso)
            visita(mod.tree, mod.name)
        return {q for q, n in conta.items() if n > 1}

    def funzione(self, nome: str | None) -> Function | None:
        """La funzione del progetto con quel nome, se chiamarla vuol dire eseguire proprio quel corpo."""
        fn = self.an.functions.get(nome or "")
        if fn is None or fn.qual in self._ripetute or not all(self._decoratore_noto(d, fn.module) for d in fn.node.decorator_list):
            return None
        return fn

    def metodo(self, cls: str, nome: str) -> Function | None:
        """Il metodo che un oggetto di quella classe esegue, se una classe figlia o un'assegnazione non lo sostituisce."""
        if (cls, nome) not in self._metodi:
            fn = self.an.method(cls, nome)
            if fn is not None and (self._volte_scritto(fn.module, nome) or any(
                    x.qual != cls and (altro := self.an.method(x.qual, nome)) is not None and altro.qual != fn.qual
                    and cls in (s.qual for s in self._stirpe(x.qual)) for x in self.an.classes.values())):
                fn = None
            self._metodi[cls, nome] = fn
        fn = self._metodi[cls, nome]
        return self.funzione(fn.qual) if fn is not None else None

    def _decoratore_noto(self, d: ast.expr, mod: Module) -> bool:
        nome = _dotted(d.func if isinstance(d, ast.Call) else d) or ""
        testa, _, resto = nome.partition(".")
        return (self.nome_di_modulo(mod, testa, resto) or "") in DECORATORI_NOTI or \
            (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in METODI_ROTTA) or \
            nome.endswith(".before_request")

    def produce(self, fn: Function | None) -> bool:
        """C'e' un `yield`: chiamarla non esegue ancora niente."""
        if fn is None:
            return False
        if fn.qual not in self._producono:
            da_fare, trovato = list(ast.iter_child_nodes(fn.node)), False
            while da_fare and not trovato:
                n = da_fare.pop()
                trovato = isinstance(n, (ast.Yield, ast.YieldFrom))
                if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                    da_fare += ast.iter_child_nodes(n)
            self._producono[fn.qual] = trovato
        return self._producono[fn.qual]

    def non_torna(self, nome: str | None) -> bool:
        """Una funzione del progetto che finisce sempre con un errore."""
        fn = self.funzione(nome)
        if fn is None:
            return False
        ultimo = fn.node.body[-1]
        return isinstance(ultimo, ast.Raise) and not any(isinstance(n, (ast.Return, ast.Yield, ast.Try)) for n in ast.walk(fn.node))

    # ------------------------------------------------------------- costanti
    def valore_di_modulo(self, mod: Module, nome: str) -> Valore:
        """Il valore di un nome del modulo, se viene assegnato una volta sola e nessuno lo cambia."""
        if nome in mod.imports:
            return self.valore_pieno(self.an.canonical(mod.imports[nome])) or IGNOTO
        chiave = (mod.name, nome)
        if chiave in self._valori:
            return self._valori[chiave] or IGNOTO
        self._valori[chiave] = None  # una costante che dipende da se stessa
        e = self._assegnato(mod.tree.body, nome) if self.legami_di(mod.tree).get(nome) == 1 else None
        if e is None or self._cambiato(mod, nome, e):
            return IGNOTO
        v = self.PERCORSO(self, mod, None, registra=False).val(e, Stato())
        v = frozenset(a if not isinstance(a, tuple) else tuple(p if isinstance(p, str) else Dato(None, p.prove) for p in a) for a in v)
        self._valori[chiave] = v
        return v

    def _assegnato(self, corpo: list[ast.stmt], nome: str) -> ast.expr | None:
        for s in corpo:
            if isinstance(s, ast.Assign) and any(isinstance(t, ast.Name) and t.id == nome for t in s.targets):
                return s.value
            if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name) and s.target.id == nome:
                return s.value
        return None

    def _cambiato(self, mod: Module, nome: str, e: ast.expr | None = None) -> bool:
        """Qualcuno cambia `nome = e`? Prima le righe che si riconoscono dal testo, poi ogni uso del nome."""
        chiave = (mod.path, nome, id(e))
        if chiave not in self._cambiati:
            self._cambiati[chiave] = True   # due nomi che si danno a vicenda
            self._cambiati[chiave] = self._qualcuno_cambia(mod, nome) or (e is not None and self.cambiamenti.costante(mod, nome, e))
        return self._cambiati[chiave]

    def _qualcuno_cambia(self, mod: Module, nome: str) -> bool:
        """Qualcuno che vede quel nome gli aggiunge valori o lo riassegna da fuori."""
        n = re.escape(nome)
        rx = re.compile(rf"\b{n}{_CRESCE}|\.{n}\s*=(?!=)|\bglobal\s[^\n]*\b{n}\b|^\s*[\w.]+\s*=\s*(?:\w+\.)*{n}\s*(?:#.*)?$|"
                        rf"(?:setattr\(|globals\(\)|vars\()[^\n]*[\"']{n}[\"']", re.MULTILINE)
        return self._cambiato_di_nascosto(mod) or any(rx.search(r) for r in self._righe_con(mod, nome))

    def _cambiato_di_nascosto(self, mod: Module) -> bool:
        """Un ciclo che riempie il modulo da un file o dalla richiesta: `globals()[k] = v`, `setattr(config, k, v)`."""
        if mod.path not in self._nascosti:
            self._nascosti[mod.path] = self._riempito_da_fuori(mod)
        return self._nascosti[mod.path]

    def _riempito_da_fuori(self, mod: Module) -> bool:
        if _GLOBALI.search(self.sorgenti.get(mod.path, "")):
            return True
        breve = re.escape(mod.name.rsplit(".", 1)[-1])
        rx = re.compile(rf"(?:setattr\(\s*|vars\(\s*)(?:\w+\.)*(?:{breve}|modules\b[^,\n]*)\s*(?:,\s*(?![\s\"'])|\))|\b{breve}\.__dict__")
        if self._con_setattr is None:
            self._con_setattr = {rel for rel, t in self.sorgenti.items() if any(x in t for x in ("setattr(", "vars(", ".__dict__"))}
        return any(rx.search(self.sorgenti[rel]) for rel in self.vicini(mod) & self._con_setattr)

    def _righe_con(self, mod: Module, nome: str) -> list[str]:
        """Le righe che contengono quel nome, nei file che vedono il modulo."""
        if (mod.path, nome) not in self._righe:
            self._righe[mod.path, nome] = trovate = []
            for t in (self.sorgenti[rel] for rel in sorted(self.vicini(mod)) if rel in self.sorgenti):
                i = t.find(nome)
                while i >= 0:
                    fine = t.find("\n", i)
                    fine = len(t) if fine < 0 else fine
                    trovate.append(t[t.rfind("\n", 0, i) + 1:fine])
                    i = t.find(nome, fine)
        return self._righe[mod.path, nome]

    def valore_pieno(self, pieno: str) -> Valore | None:
        """Una costante di un altro modulo (`config.COLONNE`) o di una classe (`Vista.COLONNE`, `Colore.ROSSO`)."""
        testa, _, nome = pieno.rpartition(".")
        if testa in self.an.modules:
            return self.valore_di_modulo(self.an.modules[testa], nome) if nome not in self.an.modules[testa].imports else None
        if testa in self.an.classes:
            if self.an._is_enum(testa):
                return frozenset({Oggetto("valore-di-elenco", provato("scritto"))})
            return self._costante_di_classe(testa, nome)
        if pieno in self.an.classes and self.an._is_enum(pieno):
            return frozenset({Oggetto("classe-elenco", pieno)})
        return None

    def _costante_di_classe(self, cls: str, nome: str) -> Valore | None:
        c = self.an.classes[cls]
        if c.node is None:
            return None
        e = self._assegnato(c.node.body, nome) if self.legami_di(c.node).get(nome) == 1 else None
        if e is None or self._cambiato(c.module, nome, e):
            return None
        return self.PERCORSO(self, c.module, None, registra=False).val(e, Stato())

    def espressione_di(self, c: Cammino, e: ast.expr) -> ast.expr | None:
        """L'espressione assegnata a un nome che non cambia (un modello compilato, uno schema)."""
        if isinstance(e, ast.Call):
            return e
        nome = _dotted(e)
        if nome is None:
            return None
        if c.funzione is not None and c.legami.get(nome) == 1:
            return next((s.value for s in ast.walk(c.funzione.node) if isinstance(s, ast.Assign)
                         and any(isinstance(t, ast.Name) and t.id == nome for t in s.targets)), None)
        testa, _, resto = nome.partition(".")
        pieno = self.nome_di_modulo(c.modulo, testa, resto) or ""
        dove, _, ultimo = pieno.rpartition(".")
        mod = self.an.modules.get(dove)
        if mod is None or self.legami_di(mod.tree).get(ultimo) != 1:
            return None
        return self._assegnato(mod.tree.body, ultimo)

    # ------------------------------------------------------------- chiamate fra funzioni
    def chiama(self, da: Cammino, fn: Function, e: ast.Call, stato: Stato) -> Cammino | None:
        """Percorre la funzione chiamata con i valori passati qui. None se non si puo' seguire."""
        legati = self._passati(da, fn, e, stato)
        if fn.qual in da.cattura:
            da.cattura[fn.qual].append((e, legati, stato.copia()))
        if da.livello >= MAX_CHIAMATE or fn.qual in self._in_corso:
            return None
        # la stessa chiamata con gli stessi valori e gli stessi fatti (val e raffina la guardano piu' volte)
        if not self.da_ricordare(legati):
            return self._segui(da, fn, legati, stato)
        chiave = (self.chi_chiama, id(e), fn.qual, da.livello, id(da.cattura), frozenset(legati.items()), frozenset(stato.fatti.items()),
                  frozenset(self.in_piu(stato).items()))
        if chiave not in self._chiamate:
            self._chiamate[chiave] = self._segui(da, fn, legati, stato)
        return self._chiamate[chiave]

    def in_piu(self, stato: Stato) -> dict[str, Valore]:
        """Cio' che la funzione chiamata vede oltre ai suoi parametri."""
        return {}

    def da_ricordare(self, legati: dict[str, Valore]) -> bool:
        """La stessa chiamata con gli stessi valori da' sempre lo stesso risultato."""
        return True

    def fatti_di(self, s: Stato) -> dict:
        return s.fatti

    def _segui(self, da: Cammino, fn: Function, legati: dict[str, Valore], stato: Stato) -> Cammino:
        c = self.PERCORSO(self, fn.module, fn, registra=False, livello=da.livello + 1, cattura=da.cattura)
        c.di_una_chiamata = True
        fuori, in_piu = self.definite_di(da, fn), self.in_piu(stato)
        self._in_corso.append(fn.qual)
        try:
            c.finita = unisci_stati([c.blocco(fn.node.body, Stato({**fuori.nomi, **in_piu, **scelta}, dict(stato.fatti)))
                                     for scelta in uno_per_volta(legati)])
        finally:
            self._in_corso.pop()
        return c

    def definite_di(self, da: Cammino, fn: Function) -> Stato:
        """Le variabili di fuori che una funzione annidata vede. Se la funzione arriva da un'altra (`ok = in_elenco(LISTA)`)
        valgono solo quelle uguali per tutti quelli che chiamano la seconda."""
        if not fn.outer:
            return Stato()
        trovato = da.definite.get(fn.qual)
        if trovato is None:
            fuori = self.an.functions.get(fn.qual)
            while fuori is not None and fuori.outer:
                fuori = self.an.functions.get(fuori.outer)
            if fuori is not None and fuori.qual not in self._in_corso:
                self._percorri(fuori, fuori.module)
            trovato = self._definite.get(fn.qual)
        return Stato(dict(trovato.nomi), dict(trovato.fatti)) if trovato else Stato()

    def in_corso(self, fn: Function) -> bool:
        return fn.qual in self._in_corso

    def ricorda_fuori(self, c: Cammino, fn: Function, fuori: Stato) -> None:
        if not c.di_una_chiamata:
            self._definite[fn.qual] = fuori

    def _passati(self, da: Cammino, fn: Function, e: ast.Call, stato: Stato) -> dict[str, Valore]:
        a = fn.node.args
        nomi = [x.arg for x in (*a.posonlyargs, *a.args)]
        legati: dict[str, Valore] = {}
        if fn.cls and nomi and not _decorated(fn.node, "staticmethod"):
            legati[nomi.pop(0)] = frozenset({Oggetto("istanza", fn.cls)})
        if any(isinstance(x, ast.Starred) for x in e.args) or any(k.arg is None for k in e.keywords):
            for x in (*e.args, *(k.value for k in e.keywords)):
                da.val(x, stato)
            return {**legati, **dict.fromkeys(fn.params[len(legati):], IGNOTO)}
        for i, x in enumerate(e.args):
            v = da.val(x, stato)
            if i < len(nomi):
                legati[nomi[i]] = v
        for k in e.keywords:
            legati[str(k.arg)] = da.val(k.value, stato)
        for nome, predefinito in _predefiniti(fn.node).items():
            if nome not in legati:
                legati[nome] = self.PERCORSO(self, fn.module, None, registra=False).val(predefinito, Stato())
        for x in (a.vararg, a.kwarg):
            if x is not None:
                legati[x.arg] = IGNOTO
        return {n: legati.get(n, IGNOTO) for n in {*fn.params, *legati}}

    # ------------------------------------------------------------- come comincia una funzione
    def _ingresso(self, c: Cammino, fn: Function, fuori: Stato) -> Stato:
        self.ricorda_fuori(c, fn, fuori)
        stato = Stato(dict(fuori.nomi), dict(fuori.fatti))
        rotta = _rotta(fn.node)
        a = fn.node.args
        nomi = [x.arg for x in (*a.posonlyargs, *a.args)]
        proprio = nomi[0] if fn.cls and nomi and not _decorated(fn.node, "staticmethod") else None
        if proprio:
            stato.nomi[proprio] = frozenset({Oggetto("istanza", fn.cls)})
        if rotta is not None or self._e_dipendenza(fn):
            self._parametri_di_rotta(c, fn, rotta, stato, proprio)
        else:
            valori, fatti = self._dai_chiamanti(c, fn)
            stato.nomi.update({n: self._da_chi_avvia(c, fn, valori.get(n, IGNOTO)) for n in fn.params if n != proprio})
            stato.fatti.update(fatti)
        for x in (a.vararg, a.kwarg):
            if x is not None:
                stato.nomi[x.arg] = frozenset({Oggetto(RICHIESTA, "view_args")}) if x is a.kwarg else IGNOTO
        stato.nomi.update({n: c.nuovo() for n in fn.params if stato.nomi.get(n) == IGNOTO})  # da riconoscere
        for s in self._prima_della_rotta(c, fn, rotta):
            stato.fatti.update({k: (*stato.fatti.get(k, ()), *v) for k, v in s.items()})
        return stato

    # Chi crea il server dentro una funzione (`def crea_app(cartella): app = Flask(...)`) lo fa quando il programma parte.
    CREANO_IL_SERVER = re.compile(
        r"flask\.(?:Flask|Blueprint)|fastapi\.(?:FastAPI|APIRouter)|starlette\.applications\.Starlette|aiohttp\.web\.Application|"
        r"bottle\.Bottle|tornado\.web\.Application|sanic\.Sanic|quart\.Quart|(?:http\.server|socketserver)\.\w*Server")

    def _da_chi_avvia(self, c: Cammino, fn: Function, v: Valore) -> Valore:
        """Il parametro di una funzione che crea il server, se nessuno nel progetto la chiama: lo sceglie chi avvia il
        programma, non chi manda la richiesta."""
        return provato("programma") if v == IGNOTO and self._crea_il_server(c, fn) else v

    def _crea_il_server(self, c: Cammino, fn: Function) -> bool:
        if fn.qual not in self._avviano:
            pezzi, trovata = list(ast.iter_child_nodes(fn.node)), False
            while pezzi and not trovata:
                n = pezzi.pop()
                trovata = isinstance(n, ast.Call) and bool(self.CREANO_IL_SERVER.fullmatch(c.nome_pieno(n.func, Stato()) or ""))
                if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    pezzi += ast.iter_child_nodes(n)
            self._avviano[fn.qual] = trovata and not self._cerca_citazioni(fn)
        return self._avviano[fn.qual]

    def _e_dipendenza(self, fn: Function) -> bool:
        """Usata con Depends(...): i suoi parametri li riempie FastAPI dalla richiesta."""
        dipende = re.compile(rf"\bDepends\(\s*(?:\w+\.)*{re.escape(fn.node.name)}\b")
        return fn.cls is None and any(dipende.search(r) for r in self._righe_con(fn.module, fn.node.name))

    def _parametri_di_rotta(self, c: Cammino, fn: Function, rotta: tuple[str, str] | None, stato: Stato, proprio: str | None) -> None:
        fastapi = any(v.split(".")[0] in ("fastapi", "starlette", "litestar") for v in fn.module.imports.values())
        predefiniti = _predefiniti(fn.node)
        a = fn.node.args
        numeri = set(re.findall(r"<(?:int|float|uuid):(\w+)>", rotta[0] if rotta else ""))
        for x in (*a.posonlyargs, *a.args, *a.kwonlyargs):
            if x.arg == proprio:
                continue
            if x.arg in numeri:
                m = c.perche(fn.node, M_("la rotta accetta solo un numero o un codice ben formato per {nome}", nome=x.arg))
                stato.nomi[x.arg] = provato("numero", m)
            elif fastapi:
                stato.nomi[x.arg] = self._parametro_fastapi(c, x, predefiniti.get(x.arg), stato)
            else:
                stato.nomi[x.arg] = self.lib.della_richiesta("view_args", x.arg)

    def _parametro_fastapi(self, c: Cammino, x: ast.arg, predefinito: ast.expr | None, stato: Stato) -> Valore:
        dipende = _dipendenza(x, predefinito)
        if dipende is not None:
            nome = _dotted(dipende) or ""
            testa, _, resto = nome.partition(".")
            fn = self.funzione(self.nome_di_modulo(c.modulo, testa, resto))
            if fn is None or fn.qual in self._in_corso:
                return IGNOTO
            dentro = self.cammina(fn, Stato(), livello=c.livello + 1)
            fini = unisci_stati([s for _, _, s in dentro.ritorni] + ([dentro.finita] if dentro.finita else []))
            if fini is not None and not dentro.genera:
                stato.fatti.update({k: v for k, v in fini.fatti.items() if _della_richiesta(k)})
            return unione([v for _, v, _ in dentro.ritorni]) if dentro.ritorni and not dentro.genera else IGNOTO
        v = self.valore_del_tipo(c.modulo, x.annotation, M_("FastAPI"), x.arg)
        vincoli = self._vincoli(c.modulo, predefinito, x.arg) if isinstance(predefinito, ast.Call) else ()
        base = v if v is not None else dato((RICHIESTA, "param", x.arg))
        if not vincoli:
            return base
        return frozenset((Dato((RICHIESTA, "param", x.arg), vincoli),) if isinstance(a, tuple) else a for a in base)

    # ------------------------------------------------------------- tipi controllati davvero (FastAPI, Pydantic)
    def valore_del_tipo(self, mod: Module, t: ast.expr | None, chi: Testo | str, nome: str, giro: int = 0) -> Valore | None:
        """Cosa puo' valere un campo che la libreria controlla sul tipo dichiarato; None se il tipo non dice niente."""
        if isinstance(t, ast.Constant) and isinstance(t.value, str):
            try:
                t = ast.parse(t.value, mode="eval").body
            except (SyntaxError, ValueError):
                return None
        if t is None or giro > 5:
            return None
        if isinstance(t, ast.BinOp):
            parti = [self.valore_del_tipo(mod, x, chi, nome, giro + 1) for x in (t.left, t.right) if not _nullo(x)]
            return None if any(p is None for p in parti) else unione([p for p in parti if p is not None])
        if isinstance(t, ast.Subscript):
            return self._tipo_composto(mod, t, chi, nome, giro)
        m = Motivo(M_("{chi} accetta per {nome} solo il tipo dichiarato", chi=chi, nome=nome), mod.path, getattr(t, "lineno", 0))
        if isinstance(t, ast.Call):
            prove = self._vincoli(mod, t, nome)
            return dato(None, *prove) if prove else None
        ultimo = (_dotted(t) or "").split(".")[-1]
        cls = self.an.class_of(t, mod)
        if cls and self.an._is_enum(cls):
            return frozenset({Oggetto("valore-di-elenco", provato("elenco", m))})
        if cls:
            campi = self.campi_del_modello(cls)
            return frozenset({Oggetto("campi", campi)}) if campi is not None else None
        return provato("numero", m) if ultimo in _TIPI_NUMERO else None

    def _tipo_composto(self, mod: Module, t: ast.Subscript, chi, nome: str, giro: int) -> Valore | None:
        base = (_dotted(t.value) or "").split(".")[-1]
        parti = list(t.slice.elts) if isinstance(t.slice, ast.Tuple) else [t.slice]
        if base == "Literal":
            m = Motivo(M_("{chi} accetta per {nome} solo i valori scritti nel tipo", chi=chi, nome=nome), mod.path, t.lineno)
            return provato("elenco", m)
        if base == "Annotated" and parti:
            v = self.valore_del_tipo(mod, parti[0], chi, nome, giro + 1)
            prove = tuple(p for x in parti[1:] if isinstance(x, ast.Call) for p in self._vincoli(mod, x, nome))
            return v if v is not None else dato((RICHIESTA, "param", nome), *prove) if prove else None
        if base in ("Optional", "Union"):
            dentro = [self.valore_del_tipo(mod, x, chi, nome, giro + 1) for x in parti if not _nullo(x)]
            return None if any(x is None for x in dentro) else unione([x for x in dentro if x is not None])
        if base in ("list", "List", "set", "Set", "Sequence", "tuple", "Tuple", "frozenset"):
            v = self.valore_del_tipo(mod, parti[0], chi, nome, giro + 1)
            return frozenset({Elenco(v)}) if v is not None else None
        return None

    def _vincoli(self, mod: Module, e: ast.Call, nome: str) -> tuple[Prova, ...]:
        """Query(pattern="^[a-z]+$"), Field(pattern=...), constr(regex=...), conint(...)."""
        ultimo = (_dotted(e.func) or "").split(".")[-1]
        if ultimo in ("conint", "confloat", "condecimal", "condate"):
            return (Prova("numero", (Motivo(M_("{nome} deve essere un numero", nome=nome), mod.path, e.lineno),)),)
        modello = next((k.value for k in e.keywords if k.arg in ("pattern", "regex")), None)
        scritti = testi(self.PERCORSO(self, mod, None, registra=False).val(modello, Stato())) if modello is not None else None
        if not scritti or len(scritti) != 1:
            return ()
        m = Motivo(M_("{nome} deve rispettare il modello {modello}", nome=nome, modello=scritti[0][:60]), mod.path, e.lineno)
        p = prova_da_modello(scritti[0], True, False, m)
        return (p,) if p is not None else ()

    def campi_del_modello(self, cls: str) -> tuple[tuple[str, Valore], ...] | None:
        """I campi di un modello Pydantic con cio' che il modello controlla; None se la classe non e' un modello."""
        noti = self.an.model(cls)
        if noti is None:
            return None
        chiave = (cls, "<campi>", False)
        if chiave in self._attributi:
            return ()
        self._attributi[chiave] = IGNOTO
        out: dict[str, Valore] = {}
        for c in reversed(self._stirpe(cls)):
            for s in c.node.body if c.node is not None else ():
                if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name):
                    out[s.target.id] = self._campo(c, s, noti.get(s.target.id, (None, None, []))[2])
        del self._attributi[chiave]
        return tuple(out.items())

    def _campo(self, c: Class, s: ast.AnnAssign, validatori: list[str]) -> Valore:
        nome = s.target.id if isinstance(s.target, ast.Name) else ""
        v = self.valore_del_tipo(c.module, s.annotation, M_("il modello {nome}", nome=c.qual.rsplit(".", 1)[-1]), nome)
        if isinstance(s.value, ast.Call) and (prove := self._vincoli(c.module, s.value, nome)):
            v = dato(("campo", c.qual, nome), *prove)
        for qual in validatori:
            fn = self.an.functions.get(qual)
            if fn is None or len(fn.params) < 2 or _prima_del_tipo(fn.node):
                continue
            dentro = self.PERCORSO(self, fn.module, fn, registra=False, livello=2)
            inizio = Stato({fn.params[1]: v or dato(("campo", c.qual, nome))})
            dentro.blocco(fn.node.body, inizio)
            if dentro.ritorni:
                v = unione([x for _, x, _ in dentro.ritorni])
        return v if v is not None else dato(("campo", c.qual, nome))

    def _stirpe(self, cls: str) -> list[Class]:
        out, da_fare = [], [cls]
        while da_fare and len(out) < 20:
            c = self.an.classes.get(da_fare.pop(0))
            if c is None or c in out:
                continue
            out.append(c)
            da_fare += [b for b in (self.an.class_of(x, c.module) for x in c.bases) if b]
        return out

    def convalidato(self, c: Cammino, f: ast.Attribute, stato: Stato) -> Valore | None:
        """`Modello.model_validate(dati)`, `Schema().load(dati)`."""
        nome = c.nome_pieno(f.value, stato)
        if nome in self.an.classes and f.attr != "load":
            campi = self.campi_del_modello(str(nome))
            return frozenset({Oggetto("campi", campi)}) if campi is not None else None
        e = self.espressione_di(c, f.value)
        if not isinstance(e, ast.Call) or f.attr not in ("load", "loads"):
            return None
        cls = self.an.class_of(e.func, c.modulo)
        if cls is None or any(k.arg in ("partial", "unknown") for k in e.keywords):
            return None
        campi = self._campi_di_schema(cls)
        return frozenset({Oggetto("campi", campi)}) if campi else None

    def _campi_di_schema(self, cls: str) -> tuple[tuple[str, Valore], ...]:
        """I campi di uno Schema di marshmallow."""
        out = []
        for c in self._stirpe(cls):
            if not any((_dotted(b) or "").split(".")[-1] in ("Schema", "SQLAlchemySchema") or self.an.class_of(b, c.module) for b in c.bases):
                return ()
            for s in c.node.body if c.node is not None else ():
                if isinstance(s, ast.Assign) and isinstance(s.value, ast.Call) and isinstance(s.targets[0], ast.Name):
                    out.append((s.targets[0].id, self._campo_di_schema(c, s.targets[0].id, s.value)))
        return tuple(out)

    def _campo_di_schema(self, c: Class, nome: str, e: ast.Call) -> Valore:
        tipo = (_dotted(e.func) or "").split(".")[-1]
        m = Motivo(M_("lo schema {schema} controlla il campo {nome}", schema=c.qual.rsplit(".", 1)[-1], nome=nome), c.module.path, e.lineno)
        if tipo in _CAMPI_NUMERO:
            return provato("numero", m)
        if tipo == "List" and e.args and isinstance(e.args[0], ast.Call):
            return frozenset({Elenco(self._campo_di_schema(c, nome, e.args[0]))})
        regola = next((k.value for k in e.keywords if k.arg == "validate"), None)
        for r in (regola.elts if isinstance(regola, (ast.List, ast.Tuple)) else [regola]):
            if not isinstance(r, ast.Call) or not r.args:
                continue
            quale = (_dotted(r.func) or "").split(".")[-1]
            v = self.PERCORSO(self, c.module, None, registra=False).val(r.args[0], Stato())
            if quale == "OneOf" and all(isinstance(a, Elenco) and testi(a.elementi) is not None for a in v):
                return provato("elenco", m)
            if quale == "Regexp" and len(r.args) == 1 and (t := testi(v)) and len(t) == 1 and (p := prova_da_modello(t[0], True, False, m)):
                return dato(("campo", c.qual, nome), p)
        return dato(("campo", c.qual, nome))

    # ------------------------------------------------------------- classi
    def costruisci(self, c: Cammino, cls: str, e: ast.Call, args: list[Valore], kw: dict, stato: Stato) -> Valore:
        if self.an._is_enum(cls):
            return self.lib._da_enum(c, e, Oggetto("classe-elenco", cls))
        campi = self.campi_del_modello(cls)
        if campi is not None:
            return frozenset({Oggetto("campi", campi)})
        if moduli.famiglia(self, cls) is not None:
            return frozenset({Oggetto("modulo", (cls, id(e), False))})
        init = self.an.method(cls, "__init__")
        if init is not None:
            self._nato(c, init, e, stato)
        if init is not None and init.qual in c.cattura:
            c.cattura[init.qual].append((e, self._passati(c, init, e, stato), stato.copia()))
        return frozenset({Oggetto("istanza", cls)})

    def _nato(self, c: Cammino, init: Function, e: ast.Call, stato: Stato) -> None:
        """`archivio = Archivio(cartella)` nella funzione che crea il server, fuori da cicli e da altre funzioni: succede
        una volta sola, prima di ogni richiesta, e le rotte scritte piu' sotto usano quell'oggetto."""
        fn = c.funzione
        if fn is None or fn.outer is not None or fn.qual not in self._in_corso or not self._crea_il_server(c, fn):
            return
        if any(e is x for n in ast.walk(fn.node) if isinstance(n, (ast.For, ast.AsyncFor, ast.While, ast.comprehension)) for x in ast.walk(n)):
            return
        self._nati[id(e)] = (e, self._passati(c, init, e, stato), stato.copia())

    def attributo_di(self, cls: str, nome: str) -> Valore:
        """`self.radice`: una costante della classe, o cio' che __init__ ci mette se nessun altro lo cambia."""
        chiave = (cls, nome, self.chi_chiama)
        if chiave in self._attributi:
            return self._attributi[chiave]
        self._attributi[chiave] = IGNOTO
        self._attributi[chiave] = v = self._attributo_di(cls, nome)
        return v

    def _attributo_di(self, cls: str, nome: str) -> Valore:
        volte = self._volte_scritto(self.an.classes[cls].module, nome)
        if any(x in r for c in self._stirpe(cls) for r in self._sorgente_di(c) for x in self.lib.CAMPI_NASCOSTI):
            return IGNOTO
        figlie = [x for x in self.an.classes.values() if x.node is not None and x.qual != cls
                  and self.legami_di(x.node).get(nome) and cls in (s.qual for s in self._stirpe(x.qual))]
        for c in self._stirpe(cls):
            if volte == 0 and (v := self._costante_di_classe(c.qual, nome)) is not None:
                return unione([v, *(self._costante_di_classe(x.qual, nome) or IGNOTO for x in figlie)])
        init = self.an.method(cls, "__init__")
        return self._dal_costruttore(cls, init, nome) if volte == 1 and init is not None and init.params else IGNOTO

    def _dal_costruttore(self, cls: str, init: Function, nome: str) -> Valore:
        """`self.nome = ...` in `__init__`, con cio' che passano tutti quelli che costruiscono la classe."""
        for i, s in enumerate(init.node.body):
            dove = s.targets[0] if isinstance(s, ast.Assign) else s.target if isinstance(s, ast.AnnAssign) else None
            if isinstance(dove, ast.Attribute) and dove.attr == nome and _dotted(dove.value) == init.params[0]:
                dentro = self.PERCORSO(self, init.module, init, registra=False, livello=1)
                valori, fatti = self._dai_chiamanti(dentro, init)
                stato = Stato({n: valori.get(n, IGNOTO) for n in init.params}, dict(fatti))
                stato.nomi[init.params[0]] = frozenset({Oggetto("istanza", cls)})
                fine = dentro.blocco(init.node.body[:i], stato)
                if fine is None or s.value is None:
                    return IGNOTO
                v = fine.visto(dentro.val(s.value, fine))
                return IGNOTO if any(isinstance(a, Elenco) for a in v) and self.cambiamenti.campo(init.module, nome, s.value) else v
        return self._scritto_piu_dentro(cls, init, nome)

    def _scritto_piu_dentro(self, cls: str, init: Function, nome: str) -> Valore:
        """`campi, self.formula = FORMULE[nome]`, anche dentro un try o un if di `__init__`."""
        suo = self.an.classes[cls].node
        if suo is None or self.legami_di(suo).get(nome):   # la classe ha gia' un valore: resta quello, su qualche strada
            return IGNOTO
        dentro = self.PERCORSO(self, init.module, init, registra=False, livello=1)
        dentro.osserva = (init.params[0], nome)
        valori, fatti = self._dai_chiamanti(dentro, init)
        stato = Stato({n: valori.get(n, IGNOTO) for n in init.params}, dict(fatti))
        stato.nomi[init.params[0]] = frozenset({Oggetto("istanza", cls)})
        dentro.blocco(init.node.body, stato)
        v = unione(dentro.osservati) if dentro.osservati else IGNOTO
        return v if all(isinstance(a, tuple) for a in v) else IGNOTO

    def campo_comune(self, c: Cammino, oggetto: str, nome: str) -> Valore:
        """`g.anno` di Flask: cio' che ci mettono tutti quelli che ci scrivono (un decoratore, before_request)."""
        chiave = (oggetto, nome, self.chi_chiama)
        if chiave not in self._attributi:
            self._attributi[chiave] = IGNOTO
            self._attributi[chiave] = self._campo_comune(c, oggetto, nome)
        return self._attributi[chiave]

    def _campo_comune(self, c: Cammino, oggetto: str, nome: str) -> Valore:
        testa = re.escape(oggetto.rsplit(".", 1)[-1])
        valori: list[Valore] = []
        for rel in sorted(self.vicini(c.modulo)):
            mod = self.per_file.get(rel)
            if mod is None or re.search(rf"\b{testa}\.(?:__dict__|setdefault\()|setattr\(\s*(?:\w+\.)*{testa}\b", self.sorgenti[rel]):
                return IGNOTO
            scritti = {id(n): n for n in ast.walk(mod.tree) if isinstance(n, ast.Attribute) and n.attr == nome and isinstance(n.ctx, ast.Store)}
            for s in ast.walk(mod.tree):
                if isinstance(s, ast.Assign) and any(id(t) in scritti for t in s.targets):
                    for t in s.targets:
                        scritti.pop(id(t), None)
                    valori.append(self._valore_scritto(mod, s))
            if scritti:   # in una coppia, in un ciclo, con +=
                return IGNOTO
        return unione(valori) if valori else IGNOTO

    def _valore_scritto(self, mod: Module, s: ast.Assign) -> Valore:
        """Il valore che l'istruzione assegna, percorsa la funzione che la contiene; solo prove che non dipendono da lei."""
        radice = self._radice(mod, s.lineno)
        if radice is not None and radice.qual in self._in_corso:
            return IGNOTO
        try:
            visti = self.registro.get(id(s.value)) if self._percorri(radice, mod) else None
        except TroppoLungo:
            return IGNOTO
        return anonimo(unione(visti)) if visti else IGNOTO

    def _volte_scritto(self, mod: Module, nome: str) -> int:
        """Quante volte, nei file che vedono il modulo, si scrive in un campo con quel nome."""
        scrive = re.compile(rf"\.{re.escape(nome)}(?:{_CRESCE}|\s*(?::[^=\n]+)?=(?!=))|\bsetattr\([^\n]*[\"']{re.escape(nome)}[\"']")
        return sum(len(scrive.findall(r)) for r in self._righe_con(mod, nome))

    def _sorgente_di(self, c: Class) -> list[str]:
        if c.node is None:
            return []
        return self.sorgenti.get(c.module.path, "").splitlines()[_inizio(c.node) - 1:c.node.end_lineno]

    # ------------------------------------------------------------- chi chiama la funzione
    def _dai_chiamanti(self, c: Cammino, fn: Function) -> tuple[dict[str, Valore], dict]:
        """Cosa passano TUTTI quelli che chiamano la funzione, e cosa hanno gia' controllato. Vuoto se la funzione si
        puo' chiamare da un punto che non si vede."""
        if not self.chi_chiama or self._catena >= MAX_CATENA or not fn.params:
            return {}, {}
        chiamate = self._citazioni(fn)
        if not chiamate or len(chiamate) > MAX_CHIAMANTI:
            return {}, {}
        prese = self._prese(fn, chiamate)
        if prese is None or not {id(e) for _, e in chiamate} <= {id(e) for e, _, _ in prese}:
            return {}, {}  # qualche chiamata non e' stata raggiunta
        insieme = unisci_stati([Stato({n: s.visto(v) for n, v in legati.items()}, self.fatti_di(s)) for _, legati, s in prese])
        return (insieme.nomi, {k: v for k, v in insieme.fatti.items() if _della_richiesta(k)}) if insieme else ({}, {})

    def _prese(self, fn: Function, chiamate: list[tuple[Module, ast.Call]]) -> list[tuple[ast.Call, dict[str, Valore], Stato]] | None:
        """Ogni chiamata coi valori che passa; None se per saperlo si dovrebbe ripercorrere una funzione gia' in corso."""
        radici = {(r.qual if r else mod.name): (r, mod) for mod, e in chiamate for r in (self._radice(mod, e.lineno),)}
        prese: list[tuple[ast.Call, dict[str, Valore], Stato]] = []
        for radice, mod in radici.values():
            in_corso = radice is not None and radice.qual in self._in_corso
            if in_corso and all(id(e) in self._nati for m, e in chiamate if m is mod):
                prese += [self._nati[id(e)] for m, e in chiamate if m is mod]   # l'oggetto e' nato poco sopra
            elif in_corso or (radice is not None and radice.qual in self._ripetute):
                return None
            else:
                prese += self._chiamate_da(radice, mod).get(fn.qual, [])
        return prese

    def _chiamate_da(self, radice: Function | None, mod: Module) -> dict[str, list]:
        """Tutte le chiamate a funzioni del progetto fatte percorrendo quella funzione (o il modulo), con i valori."""
        chiave = (radice.qual if radice else f"<modulo> {mod.name}", self._catena)
        if chiave not in self._viste:
            cattura = Tutte()
            self._catena += 1
            try:
                if radice is None:
                    self.PERCORSO(self, mod, None, registra=False, cattura=cattura, livello=1).blocco(mod.tree.body, Stato())
                else:
                    self.cammina(radice, Stato(), cattura=cattura, livello=1)
            except TroppoLungo:
                cattura = Tutte()  # troppo da seguire: come se le chiamate non si vedessero
            finally:
                self._catena -= 1
            self._viste[chiave] = cattura
        return self._viste[chiave]

    def _citazioni(self, fn: Function) -> list[tuple[Module, ast.Call]]:
        if fn.qual not in self._citate:
            self._citate[fn.qual] = self._cerca_citazioni(fn)
        return self._citate[fn.qual]

    def _cerca_citazioni(self, fn: Function) -> list[tuple[Module, ast.Call]]:
        """Dove la funzione viene chiamata; [] se il suo nome compare anche in un altro modo (passata a qualcuno,
        esportata, in un file che non si e' letto)."""
        nome = fn.node.name if fn.node.name != "__init__" else (fn.cls or "").rsplit(".", 1)[-1]
        out: list[tuple[Module, ast.Call]] = []
        parola = re.compile(rf"\b{re.escape(nome)}\b")
        for rel, testo in self.sorgenti.items():
            if rel not in self.vicini(fn.module) or nome not in testo or not parola.search(testo) or ProjectContext.is_test_path(rel) or ProjectContext.is_example_path(rel):
                continue  # cio' che passano i collaudi non dice cosa arriva davvero
            mod = self.per_file.get(rel)
            if mod is None:
                return []
            trovate = None if mod.package and _riesportato(mod.tree, nome) else _usi(mod.tree, nome)
            if trovate is None:
                return []
            out += [(mod, e) for e in trovate]
        return out

    # ------------------------------------------------------------- controlli fatti prima della rotta
    def _prima_della_rotta(self, c: Cammino, fn: Function, rotta: tuple[str, str] | None) -> list[dict]:
        """I fatti provati dai decoratori del progetto e dalle funzioni before_request della stessa applicazione."""
        out = []
        rotte = [i for i, d in enumerate(fn.node.decorator_list) if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                 and d.func.attr in METODI_ROTTA]
        # sopra @app.get la rotta e' gia' registrata senza quel decoratore
        for d in fn.node.decorator_list[rotte[-1] + 1 if rotte else 0:]:
            fatti = self._da_decoratore(c, fn, d)
            if fatti:
                out.append(fatti)
        if rotta is not None:
            for f in self.an.functions.values():
                if f.module is fn.module and f.qual != fn.qual and any(_dotted(d) in (f"{rotta[1]}.before_request", f"{rotta[1]}.before_app_request")
                                               for d in f.node.decorator_list) and f.qual not in self._in_corso:
                    dentro = self.cammina(f, Stato(), livello=c.livello + 1)
                    fini = [s for e, v, s in dentro.ritorni if testi(v) == ["None"]] + ([dentro.finita] if dentro.finita else [])
                    insieme = unisci_stati(fini)
                    if insieme is not None and not dentro.genera:
                        out.append({k: v for k, v in insieme.fatti.items() if _della_richiesta(k)})
        return out

    def _da_decoratore(self, c: Cammino, fn: Function, d: ast.expr) -> dict:
        """`@controlla` o `@controlla("ordina", COLONNE)`: cosa e' provato quando il decoratore chiama la funzione."""
        nome = _dotted(d.func if isinstance(d, ast.Call) else d) or ""
        testa, _, resto = nome.partition(".")
        deco = self.funzione(self.nome_di_modulo(fn.module, testa, resto))
        if deco is None or c.livello >= 3 or not deco.params:
            return {}
        prese: list[tuple[ast.Call, dict[str, Valore], Stato]] = []
        cattura = {fn.qual: prese}
        avvolta = frozenset({Oggetto("funzione", fn.qual)})
        da = self.PERCORSO(self, fn.module, None, registra=False, cattura=cattura, livello=c.livello + 1)
        if isinstance(d, ast.Call):
            fuori = self.chiama(da, deco, d, Stato())
            deco = self._restituita(fuori)
            if deco is None or fuori is None or not deco.params:
                return {}
            stato = self.definite_di(fuori, deco)
        else:
            fuori, stato = da, Stato()
        interno = self.PERCORSO(self, deco.module, deco, registra=False, cattura=cattura, livello=c.livello + 2)
        stato.nomi[deco.params[0]] = avvolta
        interno.finita = interno.blocco(deco.node.body, stato)
        dentro = self._restituita(interno)
        if dentro is None:
            return {}
        inizio = self.definite_di(interno, dentro)
        ultimo = self.PERCORSO(self, dentro.module, dentro, registra=False, cattura=cattura, livello=c.livello + 3)
        a = dentro.node.args
        inizio.nomi.update({x.arg: self.lib.della_richiesta("view_args", x.arg) for x in (*a.posonlyargs, *a.args, *a.kwonlyargs)})
        if a.vararg:
            inizio.nomi[a.vararg.arg] = IGNOTO
        if a.kwarg:
            inizio.nomi[a.kwarg.arg] = frozenset({Oggetto(RICHIESTA, "view_args")})
        ultimo.blocco(dentro.node.body, inizio)
        insieme = unisci_stati([s for _, _, s in prese])
        return {k: v for k, v in insieme.fatti.items() if _della_richiesta(k)} if insieme else {}

    def _restituita(self, c: Cammino | None) -> Function | None:
        """La funzione che un'altra funzione restituisce."""
        valori = [v for _, v, _ in c.ritorni] if c is not None else []
        if len(valori) != 1 or len(valori[0]) != 1:
            return None
        o = next(iter(valori[0]))
        return self.funzione(str(o.dati)) if isinstance(o, Oggetto) and o.tipo == "funzione" else None


def _della_richiesta(k) -> bool:
    """Un fatto che parla solo della richiesta web: vale in tutte le funzioni che la servono."""
    return isinstance(k, tuple) and all(isinstance(p, str) or (isinstance(p, tuple) and isinstance(p[1], tuple) and p[1][:1] == (RICHIESTA,))
                                        for p in k)


def _inizio(nodo) -> int:
    return min([nodo.lineno, *(d.lineno for d in nodo.decorator_list)])


def _nullo(e: ast.expr) -> bool:
    return isinstance(e, ast.Constant) and e.value is None


def _predefiniti(nodo) -> dict[str, ast.expr]:
    a = nodo.args
    posizionali = [*a.posonlyargs, *a.args]
    out = dict(zip([x.arg for x in reversed(posizionali)], reversed(a.defaults), strict=False))
    out.update({x.arg: d for x, d in zip(a.kwonlyargs, a.kw_defaults, strict=True) if d is not None})
    return out


def _rotta(nodo) -> tuple[str, str] | None:
    """(percorso, nome dell'applicazione) di `@app.get("/x")`."""
    for d in nodo.decorator_list:
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in METODI_ROTTA and d.args \
                and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
            return d.args[0].value, _dotted(d.func.value) or ""
    return None


def _dipendenza(x: ast.arg, predefinito: ast.expr | None) -> ast.expr | None:
    """La funzione di `x = Depends(f)` o di `x: Annotated[str, Depends(f)]`."""
    candidati = [predefinito]
    if isinstance(x.annotation, ast.Subscript) and isinstance(x.annotation.slice, ast.Tuple):
        candidati += x.annotation.slice.elts[1:]
    for d in candidati:
        if isinstance(d, ast.Call) and (_dotted(d.func) or "").split(".")[-1] in ("Depends", "Security") and d.args:
            return d.args[0]
    return None


def _prima_del_tipo(nodo) -> bool:
    """@field_validator("x", mode="before"): il valore puo' ancora cambiare dopo."""
    return any(isinstance(d, ast.Call) and any(k.arg in ("mode", "pre") and not (isinstance(k.value, ast.Constant) and k.value.value == "after")
                                               for k in d.keywords) for d in nodo.decorator_list)


def _riesportato(albero: ast.Module, nome: str) -> bool:
    """`from .modulo import nome` in un __init__.py: la funzione e' offerta a chi usa il pacchetto."""
    return any(isinstance(n, ast.ImportFrom) and any(a.name == nome for a in n.names) for n in ast.walk(albero))


def uno_per_volta(legati: dict[str, Valore]) -> list[dict[str, Valore]]:
    """`leggi(request.args.get("n", "indice"))`: la funzione si percorre una volta con il valore arrivato e una con quello di
    riserva, cosi' un controllo su cio' che ne deriva si sa di quale parla."""
    tanti = {n: v for n, v in legati.items() if 1 < len(v) <= MAX_SCELTE and any(isinstance(a, tuple) and any(isinstance(p, Dato) for p in a) for a in v)}
    volte = 1
    for v in tanti.values():
        volte *= len(v)
    if not tanti or volte > MAX_VOLTE:
        return [legati]
    modi = [dict(zip(tanti, scelta, strict=True)) for scelta in product(*(sorted(v, key=repr) for v in tanti.values()))]
    return [{**legati, **{n: frozenset({a}) for n, a in modo.items()}} for modo in modi]


def _usi(albero: ast.Module, nome: str) -> list[ast.Call] | None:
    """Dove `nome` viene chiamato; None se compare anche in un altro modo."""
    chiamati = {id(n.func): n for n in ast.walk(albero) if isinstance(n, ast.Call)}
    campi = {id(k) for n in ast.walk(albero) if isinstance(n, ast.Dict) for k in n.keys}   # {"righe": righe()}
    out = []
    for n in ast.walk(albero):
        if (isinstance(n, ast.Name) and n.id == nome) or (isinstance(n, ast.Attribute) and n.attr == nome):
            if id(n) not in chiamati:
                return None
            out.append(chiamati[id(n)])
        elif isinstance(n, ast.Constant) and n.value == nome and id(n) not in campi:
            return None  # __all__, getattr(modulo, "nome")
    return out


def _conta_legami(nodo: ast.AST) -> tuple[Counter, set[str]]:
    conta: Counter = Counter()
    importati: set[tuple[str, str]] = set()
    a = getattr(nodo, "args", None)
    if isinstance(a, ast.arguments):
        conta.update(x.arg for x in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg) if x is not None)

    def visita(n: ast.AST) -> None:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            conta[n.name] += 1
            dentro = [m for m in ast.walk(n) if isinstance(m, (ast.Nonlocal, ast.Global))]
            conta.update({x: 2 for m in dentro for x in m.names})
            return
        if isinstance(n, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            conta.update(m.target.id for m in ast.walk(n) if isinstance(m, ast.NamedExpr) and isinstance(m.target, ast.Name))
            return
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            conta[n.id] += 1
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            importati.update((x.asname or x.name.split(".")[0], f"{getattr(n, 'module', '')}.{x.name if x.asname or isinstance(n, ast.ImportFrom) else x.name.split('.')[0]}")
                             for x in n.names)
        elif isinstance(n, ast.ExceptHandler) and n.name or isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            conta[n.name] += 1
        for x in ast.iter_child_nodes(n):
            visita(x)

    ciclo = isinstance(nodo, (ast.For, ast.AsyncFor, ast.While))
    for x in ast.iter_child_nodes(nodo) if ciclo else getattr(nodo, "body", []):
        visita(x)
    conta.update(x for x, _ in importati)
    return conta, {x for x, _ in importati}
