"""Le prove sul codice JavaScript e TypeScript: lo stesso cammino di python.py, sugli alberi di @babel/parser tradotti.

I file si leggono con lo stesso programma di `flow-js` (rules/flow-js.mjs) in modalita' «intero». Senza Node.js o senza
il lettore non si prova niente e i risultati restano come sono."""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Iterable
from pathlib import PurePosixPath

from tcv.context import ProjectContext
from tcv.prove import libreria_js, operazioni_js
from tcv.prove.cammino import RICHIESTA, Cammino
from tcv.prove.cammino_js import CamminoJs
from tcv.prove.dominio import IGNOTO, Motivo, Oggetto, Prova, Stato, Valore, scritto
from tcv.prove.python import ProvePython, Regione, _usi
from tcv.prove.rotte_js import Rotte, ruolo_dal_nome
from tcv.prove.traduci_js import ANONIMA, NonTradotto, Tradotto, scritto_come, traduci
from tcv.tools.flow import Analysis
from tcv.tools.flow_base import Function, Module, _dotted
from tcv.tools.flow_js import Resolver, lib_name

_FUORI = "!"        # "/src/x·js!.nome": cio' che il file offre con quel nome
_MANCA = "/manca"
_LIBRERIE = {"zod.z": "zod", "zod.v4": "zod", "zod.v3": "zod", "lodash-es": "lodash", "underscore": "lodash", "@hapi/joi": "joi", "mysql2.promise": "mysql2",
             "mysql": "mysql2", "isomorphic-dompurify": "dompurify", "validator.lib": "validator", "validator.es.lib": "validator",
             "fs-extra": "fs", "graceful-fs": "fs", "joi.default": "joi", "escape-string-regexp.default": "escape-string-regexp"}
_IMPORTA = re.compile(r"""(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*|\bimport\s*)["']([^"'\n]+)["']""")
_CON_ELEMENTI = {"map", "flatMap", "filter", "find", "findLast", "forEach", "some", "every", "reduce", "then"}


def nome_modulo(path: str) -> str:
    return "/" + path.replace(".", "·")


def chi_importa(sorgenti: dict[str, str], risolvi: Resolver) -> dict[str, set[str]]:
    """file -> i file del progetto che importa."""
    return {rel: {f for m in _IMPORTA.finditer(t) if (f := risolvi.resolve(m.group(1), rel))} - {rel} for rel, t in sorgenti.items()}


def da_leggere(sorgenti: dict[str, str], scelti: Iterable[str], risolvi: Resolver) -> list[str]:
    """I file segnalati, chi li importa (e chi importa questi) e tutto cio' che importano."""
    importa = chi_importa(sorgenti, risolvi)
    presi = {f for f in scelti if f in sorgenti}
    for _ in range(2):
        presi |= {rel for rel, quali in importa.items() if quali & presi}
    da_fare = list(presi)
    while da_fare:
        nuovi = (importa[da_fare.pop()] & sorgenti.keys()) - presi
        presi |= nuovi
        da_fare += nuovi
    return sorted(presi)


class AnalisiJs(Analysis):
    """Moduli, funzioni e classi dei file tradotti, con gli import seguiti da un file all'altro."""

    def __init__(self, alberi: dict[str, list], risolvi: Resolver):
        super().__init__({})
        self.risolvi = risolvi
        self.tradotti: dict[str, Tradotto] = {}
        for path, corpo in sorted(alberi.items()):
            try:
                tradotto = traduci(corpo)
            except (NonTradotto, RecursionError, LookupError, TypeError, AttributeError, ValueError):
                self.unreadable.append(path)
                continue
            self.tradotti[path] = tradotto
            self.modules[nome_modulo(path)] = Module(path, nome_modulo(path), tradotto.albero, False)
        for mod in self.modules.values():
            mod.imports = {n: self._destinazione(mod, *da) for n, da in self.tradotti[mod.path].importa.items()}
            self._definitions(mod)

    def _destinazione(self, mod: Module, da: str, nome: str | None) -> str:
        path = self.risolvi.resolve(da, mod.path)
        if path is not None:
            return f"{nome_modulo(path)}{_FUORI}" + (f".{nome}" if nome else "")
        if da.startswith((".", "/")):
            return _MANCA
        libreria = lib_name(da)
        return libreria if nome in (None, "default") else f"{libreria}.{nome}"

    def canonical(self, dotted: str) -> str:
        for _ in range(8):
            testa, fuori, resto = dotted.partition(_FUORI)
            if not fuori:
                return dotted if dotted.startswith("/") else _libreria(dotted)
            mod = self.modules.get(testa)
            if mod is None:
                return _MANCA
            nome, _, coda = resto.removeprefix(".").partition(".")
            tradotto = self.tradotti[mod.path]
            if tradotto.intero and nome not in tradotto.esporta:   # module.exports = x: il modulo e' x
                dotted = f"{testa}.{tradotto.intero}" + (f".{nome}" if nome else "")
            elif not nome:
                return dotted
            else:
                trovato = self._offerto(mod, nome, set())
                if trovato is None:
                    return _MANCA
                dotted = trovato
            dotted += f".{coda}" if coda else ""
        return _MANCA

    def _offerto(self, mod: Module, nome: str, visti: set[str]) -> str | None:
        """Dove sta davvero cio' che il file offre con quel nome."""
        if mod.path in visti:
            return None
        visti.add(mod.path)
        t = self.tradotti[mod.path]
        if nome in t.esporta:
            locale = t.esporta[nome]
            return mod.imports.get(locale, f"{mod.name}.{locale}")
        if nome in t.riesporta:
            return self._destinazione(mod, *t.riesporta[nome])
        for da in t.tutto_da:
            path = self.risolvi.resolve(da, mod.path)
            altro = self.modules.get(nome_modulo(path)) if path else None
            if altro is not None and nome != "default" and (trovato := self._offerto(altro, nome, visti)) is not None:
                return trovato
        # `import x from "./comune.cjs"`: il modulo intero
        return f"{mod.name}{_FUORI}" if nome == "default" and "default" not in t.esporta and (t.esporta or t.tutto_da) else None


def _libreria(nome: str) -> str:
    for vecchio, nuovo in _LIBRERIE.items():
        if nome == vecchio or nome.startswith(vecchio + "."):
            return nuovo + nome[len(vecchio):]
    for davanti in ("globalThis.", "window.", "global."):
        nome = nome.removeprefix(davanti)
    return nome


def _di_una_richiesta(pezzo) -> bool:
    """Il pezzo di un fatto che parla di un dato della richiesta: `("dato", ("richiesta", "query", "id"))`."""
    return isinstance(pezzo, tuple) and isinstance(pezzo[1], tuple) and pezzo[1][:1] == (RICHIESTA,)


class ProveJavascript(ProvePython):
    PERCORSO = CamminoJs
    lib = libreria_js
    TIPI = operazioni_js.TIPI

    def __init__(self, sorgenti: dict[str, str], alberi: dict[str, list], risolvi: Resolver | None = None, pacchetti: dict[str, dict] | None = None):
        super().__init__(sorgenti, analisi=AnalisiJs(alberi, risolvi or Resolver(sorgenti)))
        self.pacchetti = pacchetti or {}
        self.sospesi: dict[int, list] = {}      # prove che valgono quando un esito viene controllato
        self.relativi: dict[int, tuple] = {}
        self.raccolte: list[list] = []          # gli stati alle chiamate di next(), per ogni middleware in corso
        self.qual_di_nodo = {id(f.node): q for q, f in self.an.functions.items()}
        self.rotte = Rotte(self)
        self.zona: Regione | None = None
        self.fuoco: Regione | None = None
        self._numero = 0
        self._numeri: dict = {}
        self._cambiati_dopo: set[int] = set()
        self._istanze: dict[str, list[str]] | None = None
        self._righe_del_file: dict[str, list[str]] = {}
        self._scritture: dict[str, Counter] = {}
        self.query_riletta = self._express() is None or self._express() >= 5   # type: ignore[operator]

    IMPORTA_A_SORPRESA = re.compile(r"\b(?:require|import)\(\s*(?![\s\"'])")

    def gia_al_sicuro(self, chiamata: ast.Call, nome: str, modulo: Module, cammino: Cammino) -> Motivo | None:
        return operazioni_js.si_collega_controllando(chiamata, nome, modulo, lambda f: cammino.nome_pieno(f, Stato()) or "")

    def _chi_importa(self) -> dict[str, set[str]]:
        return chi_importa(self.sorgenti, self.an.risolvi)   # type: ignore[attr-defined]

    def _express(self) -> int | None:
        """La versione di Express: dalla 5 req.query si rilegge ogni volta e cio' che ci si scrive va perso."""
        for dati in self.pacchetti.values():
            for gruppo in ("dependencies", "devDependencies"):
                v = dati.get(gruppo)
                if isinstance(v, dict) and (m := re.search(r"\d+", str(v.get("express", "")))):
                    return int(m.group())
        return None

    # ------------------------------------------------------------- la domanda
    CREANO_IL_SERVER = re.compile(r"(?:express|fastify|koa|hono)(?:\.(?:default|Router|Hono|fastify|express))*|@koa/router|"
                                  r"https?2?\.create(?:Secure)?Server")

    def motivo(self, file: str, tipo: str, regione: Regione):
        self.zona = regione
        return super().motivo(file, tipo, regione)

    def _radice(self, modulo: Module, riga: int) -> Function | None:
        return self._radice_in(modulo, riga, self.zona[1] if self.zona and self.zona[0] == riga and self.per_file.get(modulo.path) else None)

    def _radice_in(self, modulo: Module, riga: int, colonna: int | None) -> Function | None:
        trovate = [f for f in self.an.functions.values() if f.module is modulo and f.outer is None
                   and f.node.lineno <= riga <= (f.node.end_lineno or 0)]
        if colonna is not None:
            qui = (riga, colonna - 1)
            trovate = [f for f in trovate if (f.node.lineno, f.node.col_offset) <= qui < (f.node.end_lineno or 0, f.node.end_col_offset or 0)]
        fn = min(trovate, key=lambda f: (f.node.lineno, f.node.col_offset), default=None)
        self.fuoco = None
        if fn is not None and fn.node.name.startswith(ANONIMA) and self._data_a_una_lista(modulo, fn):
            self.fuoco = (riga, colonna, riga, colonna)
            return None
        return fn

    def _data_a_una_lista(self, modulo: Module, fn: Function) -> bool:
        """`LISTA.forEach(x => ...)` fuori da ogni funzione: si percorre il file, con gli elementi della lista."""
        for n in ast.walk(modulo.tree):
            if isinstance(n, ast.Call) and any(isinstance(a, ast.Name) and a.id == fn.node.name for a in n.args):
                return isinstance(n.func, ast.Attribute) and n.func.attr in _CON_ELEMENTI
        return False

    def _percorri(self, radice: Function | None, modulo: Module) -> bool:
        if radice is not None or self.fuoco is None:
            return super()._percorri(radice, modulo)
        nome = (f"<modulo> {modulo.name} {self.fuoco[:2]}", self.chi_chiama)
        if nome not in self._percorse:
            self._percorse[nome] = False
            self.PERCORSO(self, modulo, None, registra=True).blocco(modulo.tree.body, Stato())
            self._percorse[nome] = True
        return self._percorse[nome]

    def da_guardare(self, fn: Function) -> bool:
        return self.fuoco is None or fn.node.lineno <= self.fuoco[0] <= (fn.node.end_lineno or 0)

    # ------------------------------------------------------------- strumenti per il cammino
    def numero_nuovo(self) -> int:
        self._numero += 1
        return self._numero

    def numero_di(self, o) -> int:
        """Sempre lo stesso numero per lo stesso oggetto; uno nuovo se l'oggetto non si riconosce o e' cambiato."""
        dati = getattr(o, "dati", None)
        noto = isinstance(dati, frozenset) and all(isinstance(a, tuple) and all(isinstance(p, str) or p.chi is not None for p in a) for a in dati)
        n = self._numeri.get(o) if noto else None
        if n is None or n in self._cambiati_dopo:
            n = self.numero_nuovo()
            if noto:
                self._numeri[o] = n
        return n

    def parametri_cambiati(self, n: int) -> None:
        self._cambiati_dopo.add(n)

    def aggiungi_fatto(self, stato: Stato, k, p: Prova) -> None:
        if p not in stato.fatti.get(k, ()):
            stato.fatti[k] = (*stato.fatti.get(k, ()), p)

    def va_avanti(self, stato: Stato | None) -> None:
        if self.raccolte:
            self.raccolte[-1].append(None if stato is None else stato.copia())

    def percorri_con(self, da: Cammino, fn: Function, inizio: Stato, *, registra: bool) -> CamminoJs:
        c = self.PERCORSO(self, fn.module, fn, registra=registra, cattura=da.cattura, livello=da.livello + 1)
        c.di_una_chiamata = not registra or da.di_una_chiamata
        self._in_corso.append(fn.qual)
        try:
            c.finita = c.blocco(fn.node.body, inizio)
        finally:
            self._in_corso.pop()
        return c

    def funzione_da(self, da: Cammino, e: ast.expr) -> tuple[Function, Stato] | None:
        """La funzione che l'espressione da': `controlla`, `valida(schema)`, `valida(schema)(funzione)`; con le variabili
        che vede."""
        if isinstance(e, ast.Call):
            chi = self.funzione_da(da, e.func)
            if chi is None or self.in_corso(chi[0]):
                return None
            fn, inizio = chi
            inizio.nomi.update(self._passati(da, fn, e, Stato()))
            c = self.percorri_con(da, fn, inizio, registra=False)
            dentro = self._restituita(c)
            return (dentro, self.definite_di(c, dentro)) if dentro is not None else None
        v = da.val(e, Stato())
        a = next(iter(v)) if len(v) == 1 else None
        fn = self.funzione(str(a.dati)) if isinstance(a, Oggetto) and a.tipo == "funzione" else None
        return (fn, self.definite_di(da, fn)) if fn is not None else None

    def scritto_qui(self, modulo: Module, e: ast.AST) -> str:
        """L'espressione com'e' scritta nel file."""
        righe = self._righe_del_file.setdefault(modulo.path, self.sorgenti.get(modulo.path, "").split("\n"))
        riga, da, fine, a = (getattr(e, x, 0) or 0 for x in ("lineno", "col_offset", "end_lineno", "end_col_offset"))
        if riga == fine and 0 < riga <= len(righe) and righe[riga - 1][da:a]:
            return righe[riga - 1][da:a]
        return scritto_come(_dotted(e) or "...")

    # ------------------------------------------------------------- nomi, valori, campi
    def solo_importato(self, nodo: ast.AST, nome: str) -> bool:
        return False   # qui gli import non sono istruzioni

    def parametro_libero(self, nome: str) -> bool:
        """Express 5: `/file/*percorso` da' una lista di pezzi."""
        return any(f"*{nome}" in t for t in self.sorgenti.values()) or nome == "0"

    def valore_pieno(self, pieno: str) -> Valore | None:
        if self.funzione(pieno) is not None:
            return frozenset({Oggetto("funzione", pieno)})
        return super().valore_pieno(pieno)

    def _qualcuno_cambia(self, mod: Module, nome: str) -> bool:
        """Qualcuno che vede quel nome cambia l'oggetto o gli da' un altro nome."""
        vero = scritto_come(nome)
        n = re.escape(vero)
        rx = re.compile(rf"\b{n}\s*\.\s*(?:push|unshift|splice|set|add|delete|clear|pop|shift|fill|copyWithin)\s*\(|"
                        rf"\b{n}(?:\??\.\w+|\[[^\]\n]*\])+\s*(?:[-+*/|&?]*=)(?![=>])|\bdelete\s+{n}\b|"
                        rf"\b(?:assign|merge|extend|defaults|defineProperty|set)\(\s*{n}\b|"
                        rf"(?<!exports)(?<!exports\.{n})(?<!exports\.default)\s=\s*(?:\w+\.)*{n}\s*;?\s*(?://.*)?$|(?<!exports\.)\b{n}\s*(?:\+|-)?=(?![=>])[^\n]*\b{n}\b")
        righe = self._righe_con(mod, vero)
        if any(rx.search(r) for r in righe):
            return True
        altri = {m.group(1) for r in righe for m in re.finditer(rf"\b{n}\s*(?:\bas\b|:)\s*([A-Za-z_$][\w$]*)", r)} - {vero}
        return any(self._cambiato(mod, x) for x in altri if x not in ("string", "Record", "Set", "Map", "readonly", "Array"))

    def _volte_scritto(self, mod: Module, nome: str) -> int:
        """Quante volte, nei file che vedono il modulo, si scrive in un campo con quel nome (o lo si cambia)."""
        return sum(self._scritture_di(m)[nome] for m in self.an.modules.values() if m.path in self.vicini(mod))

    def _scritture_di(self, m: Module) -> Counter:
        if m.path not in self._scritture:
            campi: list[ast.Attribute] = []
            for n in ast.walk(m.tree):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in self.lib.MUTANO:
                    campi += [n.func.value] if isinstance(n.func.value, ast.Attribute) else []
                elif isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, ast.Store):
                    dove = n if isinstance(n, ast.Attribute) else n.value
                    campi += [dove] if isinstance(dove, ast.Attribute) else []
            self._scritture[m.path] = Counter(x.attr for x in campi)
        return self._scritture[m.path]

    def costruisci(self, c: Cammino, cls: str, e: ast.Call, args: list[Valore], kw: dict, stato: Stato) -> Valore:
        init = self.an.method(cls, "__init__")
        if init is not None:
            self._nato(c, init, e, stato)
        if init is not None and init.qual in c.cattura:
            c.cattura[init.qual].append((e, self._passati(c, init, e, stato), stato.copia()))
        return frozenset({Oggetto("istanza", cls)})

    def istanze(self) -> dict[str, list[str]]:
        """classe -> le variabili dei moduli che ne tengono un oggetto: `const utenti = new Utenti()`."""
        if self._istanze is None:
            self._istanze = {}
            for mod in self.an.modules.values():
                for s in mod.tree.body:
                    if isinstance(s, ast.Assign) and isinstance(s.targets[0], ast.Name) and isinstance(s.value, ast.Call):
                        testa, _, resto = (_dotted(s.value.func) or "@").partition(".")
                        cls = self.nome_di_modulo(mod, testa, resto)
                        if cls in self.an.classes:
                            self._istanze.setdefault(str(cls), []).append(f"{mod.name}.{s.targets[0].id}")
        return self._istanze

    # ------------------------------------------------------------- come comincia una funzione
    def in_piu(self, stato: Stato) -> dict[str, Valore]:
        """Cio' che il codice ha scritto nella richiesta: lo vedono anche le funzioni chiamate."""
        return {n: v for n, v in stato.nomi.items() if n.startswith("@") and (n == "@validati" or n[1:].split(".")[0] in {"", *libreria_js.PARTI})}

    def da_ricordare(self, legati: dict[str, Valore]) -> bool:
        return not any(isinstance(a, Oggetto) and a.tipo == "prossimo" for v in legati.values() for a in v)

    def _passati(self, da: Cammino, fn: Function, e: ast.Call, stato: Stato) -> dict[str, Valore]:
        """I valori dati ai parametri; quelli che mancano valgono undefined."""
        nomi = [x for x in fn.params if x != "this"]
        legati: dict[str, Valore] = {"this": frozenset({Oggetto("istanza", fn.cls)}) if fn.cls else IGNOTO} if "this" in fn.params else {}
        sparsi = any(isinstance(x, ast.Starred) for x in e.args)
        for i, x in enumerate(e.args):
            v = da.val(x, stato)
            if i < len(nomi) and not sparsi:
                legati[nomi[i]] = v
        if fn.node.args.vararg is not None:
            legati[fn.node.args.vararg.arg] = IGNOTO
        return {**{n: IGNOTO if sparsi else scritto("None") for n in nomi}, **legati}

    def _ingresso(self, c: Cammino, fn: Function, fuori: Stato) -> Stato:
        self.ricorda_fuori(c, fn, fuori)
        prima, ruoli = self.rotte.prima_di(fn)
        stato = Stato(dict(fuori.nomi), dict(fuori.fatti))
        params = [x for x in fn.params if x != "this"]
        if len(params) < len(fn.params):
            stato.nomi["this"] = frozenset({Oggetto("istanza", fn.cls)}) if fn.cls else IGNOTO
        noti = {n: r for i, n in enumerate(params) if (r := ruoli.get(i) or ruolo_dal_nome(n)) is not None}
        if any(r.tipo == RICHIESTA for r in noti.values()):   # un'altra richiesta: cio' che si sapeva di quella di fuori non vale
            stato.nomi = {n: v for n, v in stato.nomi.items() if n not in self.in_piu(stato)}
            stato.fatti = {k: v for k, v in stato.fatti.items() if not any(_di_una_richiesta(p) for p in k)}
        valori, fatti = self._dai_chiamanti(c, fn)
        for n in params:
            v = frozenset({noti[n]}) if n in noti else self._da_chi_avvia(c, fn, valori.get(n, IGNOTO))
            stato.nomi[n] = c.nuovo() if v == IGNOTO else v
        if fn.node.args.vararg is not None:
            stato.nomi[fn.node.args.vararg.arg] = IGNOTO
        for k, prove in (*fatti.items(), *prima.fatti.items()):
            stato.fatti[k] = (*stato.fatti.get(k, ()), *(p for p in prove if p not in stato.fatti.get(k, ())))
        stato.nomi.update(prima.nomi)
        return stato

    def fatti_di(self, s: Stato) -> dict:
        """Cio' che si sa della richiesta, tranne le parti che il codice ha riscritto."""
        scritte = [n[1:] for n in self.in_piu(s) if n != "@validati"]
        if not scritte:
            return s.fatti
        return {k: v for k, v in s.fatti.items() if not any(_di_una_richiesta(p) and any(
            f"{p[1][1]}.{p[1][2]}.".startswith(f"{x}.") for x in scritte) for p in k)}

    # ------------------------------------------------------------- chi chiama la funzione
    def nomi_fuori(self, fn: Function) -> set[str]:
        """I nomi con cui la funzione si puo' nominare in un altro file."""
        t = self.an.tradotti[fn.module.path]   # type: ignore[attr-defined]
        return {nome for nome, locale in t.esporta.items() if locale == fn.node.name and nome != "default"}

    def _cerca_citazioni(self, fn: Function) -> list[tuple[Module, ast.Call]]:
        nome = fn.node.name if fn.node.name != "__init__" else (fn.cls or "").rsplit(".", 1)[-1]
        if nome.startswith(ANONIMA) or self._pubblica(fn):
            return []
        an: AnalisiJs = self.an   # type: ignore[assignment]
        esporta = an.tradotti[fn.module.path].esporta
        fuori = {n for n, locale in esporta.items() if locale == nome} | ({nome} if fn.cls and fn.node.name != "__init__" else set())
        qual = fn.qual if fn.node.name != "__init__" else str(fn.cls)
        out: dict[int, tuple[Module, ast.Call]] = {}
        for rel, testo in self.sorgenti.items():
            if rel not in self.vicini(fn.module) or ProjectContext.is_test_path(rel) or ProjectContext.is_example_path(rel):
                continue
            mod = self.per_file.get(rel)
            cerca = (fuori - {"default"}) | ({nome} if mod is fn.module else set())
            if mod is not None:
                cerca |= {n for n, dove in mod.imports.items() if an.canonical(dove) == qual}
            if not any(re.search(rf"(?<![\w$]){re.escape(scritto_come(n))}(?![\w$])", testo) for n in cerca):
                continue
            if mod is None:
                return []
            for n in cerca:
                trovate = _usi(mod.tree, n)
                if trovate is None:
                    return []
                out.update({id(e): (mod, e) for e in trovate})
        return list(out.values())

    def _pubblica(self, fn: Function) -> bool:
        """La funzione e' offerta a chi usa il pacchetto (`main` o `exports` di package.json)."""
        an: AnalisiJs = self.an   # type: ignore[assignment]
        for path, dati in self.pacchetti.items():
            if dati.get("private"):
                continue
            for voce in _voci(dati):
                entrata = an.risolvi.resolve(f"./{voce.removeprefix('./')}", path)
                mod = self.per_file.get(entrata or "")
                if mod is None:
                    continue
                t = an.tradotti[mod.path]
                offerti = [*t.esporta, *t.riesporta] or [""]
                if t.tutto_da or any((fn.cls or fn.qual).startswith(an.canonical(f"{mod.name}{_FUORI}.{n}".removesuffix("."))) for n in offerti):
                    return True
        return False


def _voci(dati: dict) -> list[str]:
    """I file che un pacchetto offre: main, module, exports."""
    out = [str(dati[k]) for k in ("main", "module") if isinstance(dati.get(k), str)]
    da_fare = [dati.get("exports")]
    while da_fare:
        x = da_fare.pop()
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            da_fare += x.values()
    return [x for x in out if PurePosixPath(x).suffix in ("", ".js", ".mjs", ".cjs", ".ts")]
