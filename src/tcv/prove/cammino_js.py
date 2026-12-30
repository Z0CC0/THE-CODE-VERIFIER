"""Il cammino delle prove dentro una funzione JavaScript (tradotta da traduci_js): cio' che cambia rispetto a Python.

- Le funzioni passate a un'altra (`lista.map(x => ...)`, `app.get("/x", (req, res) => ...)`) si percorrono nel punto in
  cui vengono usate, con cio' che si sa in quel punto.
- `req.query.nome` si riconosce ovunque; se il codice lo riscrive (`req.query.n = Number(req.query.n)`) vale il nuovo.
- Il confronto `if (!(x > 0)) return` prova che x e' un numero; `if (x < 1) return` no: con un testo qualunque la
  condizione e' falsa e si va avanti."""

from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from tcv.lingua import M_
from tcv.prove import libreria_js, schemi_js
from tcv.prove.cammino import MAX_CHIAMATE, Cammino
from tcv.prove.dominio import (
    IGNOTO,
    Dato,
    Elenco,
    Oggetto,
    Prova,
    Stato,
    Valore,
    chiave_di,
    concatena,
    dato,
    provato,
    scritto,
    testi,
    unione,
    unisci_stati,
)
from tcv.prove.libreria_js import PARTI, RICHIESTA
from tcv.prove.traduci_js import ANONIMA
from tcv.tools.flow_base import Function

if TYPE_CHECKING:
    from tcv.prove.javascript import ProveJavascript

_ORDINE = (ast.Lt, ast.LtE, ast.Gt, ast.GtE)


class CamminoJs(Cammino):
    tutto: ProveJavascript

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        self.da_percorrere: dict[str, Stato] = {}   # funzioni scritte nell'istruzione in corso, con lo stato in quel punto

    # -------------------------------------------------------------- istruzioni e funzioni scritte dentro
    def istruzione(self, s: ast.stmt, stato: Stato) -> Stato | None:
        fuori, self.da_percorrere = self.da_percorrere, {}
        dopo = super().istruzione(s, stato)
        da_fare, self.da_percorrere = self.da_percorrere, fuori
        for qual, qui in da_fare.items():
            self._percorri_dentro(qual, qui)
        return dopo

    def _percorri_dentro(self, qual: str, qui: Stato) -> None:
        if (self.registra or getattr(self.cattura, "tutte", False)) and self.tutto.da_guardare(self.an.functions[qual]) \
                and not self.tutto.in_corso(self.an.functions[qual]):
            self.tutto.cammina(self.an.functions[qual], qui, registra=self.registra, cattura=self.cattura, livello=self.livello,
                               di_una_chiamata=self.di_una_chiamata)

    def _i_funzione(self, s, stato: Stato) -> Stato:
        qual = f"{self.ambito}.{s.name}"
        if self.an.functions.get(qual) is None or self.legami.get(s.name) != 1:
            return stato
        self.definite[qual] = self.catturato(stato)
        if not s.name.startswith(ANONIMA) and self.funzione is not None:
            self._percorri_dentro(qual, self.definite[qual])
        return stato

    def _e_nome(self, e: ast.Name, stato: Stato) -> Valore:
        if e.id.startswith(ANONIMA) and (qual := f"{self.ambito}.{e.id}") in self.an.functions:
            self.definite[qual] = self.da_percorrere[qual] = self.catturato(stato)
            return frozenset({Oggetto("funzione", qual)})
        return super()._e_nome(e, stato)

    def nome_pieno(self, e: ast.AST, stato: Stato) -> str | None:
        """`z.string().min` non e' una funzione di zod che si chiama string.min: con una chiamata in mezzo conta solo
        il metodo di una classe del progetto, `new Utenti().elenca`."""
        pieno = super().nome_pieno(e, stato)
        x = e
        while isinstance(x, ast.Attribute):
            x = x.value
        if pieno is None or not isinstance(x, ast.Call):
            return pieno
        fn = self.an.functions.get(pieno)
        return pieno if fn is not None and fn.cls else None

    def testo_di(self, e: ast.AST) -> str:
        return self.tutto.scritto_qui(self.modulo, e)[:60]

    # -------------------------------------------------------------- la richiesta
    def legge_richiesta(self, parte: str, nome: str, stato: Stato) -> Valore:
        """`req.query.nome`, `ctx.params.id`, `req.body.utente.nome`; con cio' che il codice ci ha scritto."""
        if parte in ("", "ctx"):
            if nome in ("request", "req"):
                return frozenset({Oggetto(RICHIESTA, "")})
            if (nuovo := stato.nomi.get(f"@.{nome}")) is not None:
                return nuovo
            nome = {"querystring": "query"}.get(nome, nome)
            return frozenset({Oggetto(RICHIESTA, nome)}) if nome in PARTI else libreria_js.della_richiesta("", nome)
        nome = nome.lower() if parte == "headers" else nome
        vero = libreria_js.della_richiesta(parte, nome)
        if parte == "params" and self.tutto.parametro_libero(nome):
            vero = dato((RICHIESTA, parte, nome))
        nuovo = stato.nomi.get(f"@{parte}.{nome}")
        if nuovo is None and "." in nome:
            base, _, ultimo = nome.rpartition(".")
            if any(n.startswith(f"@{parte}.") and f"{parte}.{nome}.".startswith(f"{n[1:]}.") for n in stato.nomi):
                nuovo = self._attributo_del_valore(self.legge_richiesta(parte, base, stato), ultimo, stato)
        if nuovo is None and (tutto := stato.nomi.get(f"@{parte}")) is not None:
            nuovo = tutto
            for x in nome.split("."):
                nuovo = self._attributo_del_valore(nuovo, x, stato)
        if nuovo is None:
            return vero
        return unione([nuovo, vero]) if parte == "query" and self.tutto.query_riletta else nuovo

    def _attributo_del_valore(self, v: Valore, nome: str, stato: Stato) -> Valore:
        finta = ast.Attribute(ast.Name("@valore", ast.Load()), nome, ast.Load(), lineno=0, col_offset=0)
        return self.lib.attributo(self, finta, v, stato)

    def _scrive_richiesta(self, base: Valore, nome: str, v: Valore, stato: Stato) -> bool:
        """`req.query.n = v`, `req.dati = v`, `ctx.state.x = v`."""
        a = next(iter(base)) if len(base) == 1 else None
        if isinstance(a, Oggetto) and a.tipo == RICHIESTA:
            if a.dati == "ctx" and nome == "body":
                return True   # Koa: e' la risposta
            davanti = "" if a.dati in ("", "ctx") else str(a.dati)
            if davanti == "" and nome in PARTI:
                chiave = f"@{nome}"
            else:
                chiave = f"@{davanti}.{nome}"
        elif isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and isinstance(a[0].chi, tuple) \
                and a[0].chi[:1] == (RICHIESTA,):
            chiave = f"@{a[0].chi[1]}.{a[0].chi[2]}.{nome}"
        else:
            return False
        for n in [n for n in stato.nomi if n.startswith(f"{chiave}.")]:
            del stato.nomi[n]
        stato.nomi[chiave] = v
        return True

    def assegna(self, dove: ast.expr, v: Valore, stato: Stato, da: ast.expr | None = None) -> None:
        if not isinstance(dove, (ast.Attribute, ast.Subscript)):
            super().assegna(dove, v, stato, da)
            return
        base = self.val(dove.value, stato)
        nomi = [dove.attr] if isinstance(dove, ast.Attribute) else testi(self.val(dove.slice, stato))
        if nomi and len(nomi) == 1 and self._scrive_richiesta(base, nomi[0], v, stato):
            return
        if any(isinstance(a, Oggetto) and a.tipo == RICHIESTA for a in base) or not isinstance(dove.value, ast.Name) \
                or not all(isinstance(a, Elenco) for a in base):
            self.dimentica_oggetto(dove.value, stato)
            return
        chiave = dove.slice if isinstance(dove, ast.Subscript) else ast.copy_location(ast.Constant(dove.attr), dove)
        self.aggiungi(dove.value, v, stato, chiave)

    def dimentica_oggetto(self, e: ast.expr, stato: Stato) -> None:
        """L'oggetto e' stato cambiato in un modo che non si segue: di lui non si sa piu' niente."""
        for a in self.val(e, stato):
            if isinstance(a, Oggetto) and a.tipo == RICHIESTA:
                for parte in [str(a.dati)] if a.dati in PARTI else sorted(PARTI):
                    for n in [n for n in stato.nomi if n.startswith(f"@{parte}.")]:
                        del stato.nomi[n]
                    stato.nomi[f"@{parte}"] = IGNOTO
            elif isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and isinstance(a[0].chi, tuple) \
                    and a[0].chi[:1] == (RICHIESTA,):
                stato.nomi[f"@{a[0].chi[1]}.{a[0].chi[2]}"] = IGNOTO
        self._lascia(e, stato)
        while isinstance(e, (ast.Attribute, ast.Subscript)):
            e = e.value
        if isinstance(e, ast.Name) and e.id in stato.nomi and not any(
                isinstance(a, Oggetto) and a.tipo in (RICHIESTA, "istanza", "risposta") for a in stato.nomi[e.id]):
            stato.nomi[e.id] = IGNOTO

    # -------------------------------------------------------------- controlli
    def raffina(self, test: ast.expr, stato: Stato, vero: bool) -> Stato | None:
        if isinstance(test, (ast.Name, ast.Attribute)) and _sempre(self.val(test, stato)) is (not vero):
            return None   # un oggetto vale sempre si', un campo che non c'e' sempre no
        dopo = super().raffina(test, stato, vero)
        if dopo is not None and isinstance(test, (ast.Name, ast.Attribute)):
            self._conferma(self.val(test, dopo), dopo, vero)
        return dopo

    def _conferma(self, v: Valore, stato: Stato, vero: bool) -> None:
        """`if (error) return`, `if (!esito.success) return`: i dati hanno superato lo schema."""
        a = next(iter(v)) if len(v) == 1 else None
        if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and isinstance(a[0].chi, tuple) \
                and a[0].chi[0] == ("se-vero" if vero else "se-falso"):
            for k, p in self.tutto.sospesi.get(a[0].chi[1], ()):
                self.tutto.aggiungi_fatto(stato, k, p)

    def _raffina_none(self, e: ast.expr, stato: Stato, e_none: bool) -> Stato | None:
        dopo = super()._raffina_none(e, stato, e_none)
        if dopo is not None and isinstance(e, (ast.Name, ast.Attribute)):
            self._conferma(self.val(e, dopo), dopo, not e_none)
        return dopo

    def _raffina_confronto(self, test: ast.Compare, stato: Stato, vero: bool) -> Stato | None:
        op, a, b = test.ops[0], test.left, test.comparators[0]
        uguale = isinstance(op, ast.Eq) is vero
        if isinstance(op, (ast.Eq, ast.NotEq)):
            for x, y in ((a, b), (b, a)):
                if isinstance(y, ast.Constant) and isinstance(y.value, bool) and uguale:
                    return self.raffina(x, stato, y.value)
                if isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id == "@tipo" and uguale:
                    self._del_tipo(x, testi(self.val(y, stato)), stato)
        if isinstance(op, _ORDINE) and vero:
            self._ordinati(test, a, b, stato)
        for x, y, verso in ((a, b, op), (b, a, _al_contrario(op))):
            if isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) and x.func.attr in ("indexOf", "search") and x.args:
                self._trovato(x, verso, y, stato, vero)
        return super()._raffina_confronto(test, stato, vero)

    def _del_tipo(self, x: ast.Call, tipi: list[str] | None, stato: Stato) -> None:
        """`typeof x === "string"`: non e' una lista; `typeof x === "number"`: e' un numero."""
        for t in tipi or []:
            if t in ("number", "bigint", "boolean"):
                m = self.perche(x, M_("controllato con typeof: e' un numero"))
                self.prova_su(x.args[0], Prova("numero", (m,)), stato)
            elif t == "string":
                self.prova_su(x.args[0], Prova("testo"), stato)

    def _ordinati(self, test: ast.Compare, a: ast.expr, b: ast.expr, stato: Stato) -> None:
        """`x > 0` risponde si' solo se x si legge come un numero."""
        for x, y in ((a, b), (b, a)):
            if isinstance(y, ast.Constant) and isinstance(y.value, (int, float)) and not isinstance(y.value, bool):
                m = self.perche(test, M_("confrontato con un numero: passano solo numeri"))
                self.prova_su(x, Prova("numero", (m,)), stato)

    def _trovato(self, x: ast.Call, op: ast.cmpop, y: ast.expr, stato: Stato, vero: bool) -> None:
        """`LISTA.indexOf(x) !== -1`, `nome.indexOf("..") === -1`, `p.indexOf(base) === 0`."""
        if not isinstance(x.func, ast.Attribute):
            return
        n = _numero_scritto(y)
        presente = {(ast.Eq, -1): False, (ast.NotEq, -1): True, (ast.Gt, -1): True, (ast.GtE, 0): True, (ast.Lt, 0): False,
                    (ast.LtE, -1): False}.get((type(op), n))
        if presente is None:
            if isinstance(op, (ast.Eq, ast.NotEq)) and n == 0 and isinstance(op, ast.Eq) is vero and x.func.attr == "indexOf":
                libreria_js.comincia_con(self, x, x.func, stato)
            return
        base = self.val(x.func.value, stato)
        if x.func.attr == "indexOf" and all(isinstance(a, Elenco) for a in base):
            if presente is vero:
                self.nell_elenco(x.args[0], x.func.value, x, stato)
        elif presente is not vero:
            if x.func.attr == "search":
                libreria_js.senza_il_modello(self, x, self.val(x.args[0], stato), x.func.value, stato)
            else:
                cercati = testi(self.val(x.args[0], stato)) or []
                if len(cercati) == 1:
                    libreria_js.senza_il_testo(self, x, x.func.value, cercati[0], stato)

    def _uguali(self, test: ast.Compare, sinistra: Valore, destra: Valore, stato: Stato) -> None:
        for e, altro in ((test.left, destra), (test.comparators[0], sinistra)):
            self.solo_protocolli(e, testi(altro) or [], test, stato, dell_indirizzo=True)
        super()._uguali(test, sinistra, destra, stato)

    def solo_protocolli(self, e: ast.expr, ammessi: list[str], dove: ast.AST, stato: Stato, *, dell_indirizzo: bool = False) -> None:
        """`u.protocol === "https:"`, `/^https?:/.test(u)`: un programma del computer non si avvia cosi'."""
        if not ammessi or not set(ammessi) <= {"https:", "http:", "mailto:"}:
            return
        prova = Prova("protocollo", (self.perche(dove, M_("controllato che il protocollo sia {protocolli}", protocolli=", ".join(ammessi))),))
        if not dell_indirizzo:
            self.prova_su(e, prova, stato)
            return
        for a in v if len(v := self.val(e, stato)) == 1 else ():
            if isinstance(a, Oggetto) and a.tipo == "protocollo" and isinstance(a.dati, frozenset) and len(a.dati) == 1:
                stato.prova(next(iter(a.dati)), prova)

    def nell_elenco(self, soggetto: ast.expr, elenco: ast.expr, dove: ast.AST, stato: Stato, *, chiavi: bool = False) -> None:
        """Il soggetto e' uno dei valori (o delle chiavi) di un elenco scritto nel codice."""
        voci = [t for a in self.val(elenco, stato) if isinstance(a, Elenco) for t in testi(a.elementi) or ["?"]]
        self.solo_protocolli(soggetto, voci, dove, stato, dell_indirizzo=True)
        for a in self.val(elenco, stato):
            valori = None if not isinstance(a, Elenco) else a.elementi if a.chiavi is None else a.chiavi if chiavi else None
            if valori is None or not valori or testi(valori) is None:
                self._nome_della_cartella(soggetto, valori, stato)
                return
        nome = self.testo_di(elenco)
        testo = M_("controllato sull'elenco fisso {nome}", nome=nome) if isinstance(elenco, (ast.Name, ast.Attribute)) else \
            M_("controllato su un elenco fisso di valori")
        self.prova_su(soggetto, Prova("elenco", (self.perche(dove, testo),), "vuoto" if "" in voci else ""), stato)

    def _nome_della_cartella(self, soggetto: ast.expr, valori: Valore | None, stato: Stato) -> None:
        """`fs.readdirSync(BASE).includes(nome)`: e' uno di quei nomi."""
        for x in valori if valori is not None and len(valori) == 1 else ():
            for p in x[0].prove if isinstance(x, tuple) and len(x) == 1 and isinstance(x[0], Dato) else ():
                if p.come == "nome":
                    self.prova_su(soggetto, p, stato)

    def _appartiene(self, test: ast.Compare, destro: ast.expr, destra: Valore, stato: Stato) -> None:
        if all(isinstance(a, Elenco) and a.chiavi is not None for a in destra):   # `x in [..]` guarda le posizioni
            self.nell_elenco(test.left, destro, test, stato, chiavi=True)

    def _non_contiene(self, test: ast.Compare, destro: ast.expr, stato: Stato) -> None:
        return   # `!("a" in x)` parla di campi, non di testo

    def non_e_nan(self, e: ast.Call, nome: str, stato: Stato) -> None:
        """`isNaN(x)` ha detto di no: x si legge come numero. Number.isNaN("abc") dice di no anche di un testo."""
        x = e.args[0]
        dentro = self._convertito(x, stato)
        if nome == "isNaN" or dentro is not None:
            m = self.perche(e, M_("controllato con {funzione}: e' un numero", funzione=nome))
            self.prova_su(dentro or x, Prova("numero", (m,)), stato)

    def _convertito(self, x: ast.expr, stato: Stato) -> ast.expr | None:
        """L'argomento di Number(x) o +x: se il risultato e' un numero lo era anche il testo (con parseInt no)."""
        if isinstance(x, ast.Call) and len(x.args) == 1 and (self.nome_pieno(x.func, stato) in ("Number", "@numero", "BigInt")):
            return x.args[0]
        return None

    def prova_su(self, e: ast.expr, p: Prova, stato: Stato) -> None:
        super().prova_su(e, p, stato)
        if p.come == "numero" and (dentro := self._convertito(e, stato)) is not None:
            super().prova_su(dentro, p, stato)

    # --- percorsi relativi
    def percorso_relativo(self, e: ast.Call, base: Valore, percorso: Valore) -> Valore:
        dove = e.args[1].id if isinstance(e.args[1], ast.Name) and self.ferma(e.args[1].id) else None
        if not self.affidabile(base) or (len(percorso) != 1 and dove is None):
            return self.nuovo()
        n = self.tutto.numero_nuovo()
        self.tutto.relativi[n] = (percorso, dove, self.testo_di(e.args[0]))
        return dato(("relativo", n), testo=True)

    def pezzo_di_relativo(self, e: ast.expr, quale: str, stato: Stato) -> None:
        """`!rel.startsWith("..") && !path.isAbsolute(rel)`: servono tutti e due i controlli."""
        a = next(iter(v)) if len(v := self.val(e, stato)) == 1 else None
        if not (isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and isinstance(a[0].chi, tuple)
                and a[0].chi[0] == "relativo"):
            return
        percorso, dove, cartella = self.tutto.relativi[a[0].chi[1]]
        m = self.perche(e, M_("controllato che resti dentro la cartella {cartella}", cartella=cartella))
        stato.prova(a, Prova("relativo", (m,), quale))
        fatti = stato.fatti.get(chiave_di(a), ())
        if {"inizio", "assoluto"} <= {p.simboli for p in fatti if p.come == "relativo"}:
            if len(percorso) == 1:
                self.dentro_di(next(iter(percorso)), Prova("dentro", (m,)), stato)
            elif stato.nomi.get(dove) == percorso:
                self.tutti_dentro(dove, Prova("dentro", (m,)), stato)

    # -------------------------------------------------------------- funzioni passate ad altre funzioni
    def _segui_funzione(self, f: ast.expr, valori: list[Valore], stato: Stato) -> tuple[CamminoJs | None, Function | None]:
        """Percorre la funzione indicata da `f` con quei valori. (None, None) se non e' una funzione del progetto."""
        a = next(iter(v)) if len(v := self.val(f, stato)) == 1 else None
        fn = self.tutto.funzione(str(a.dati)) if isinstance(a, Oggetto) and a.tipo == "funzione" else None
        if fn is None:
            return None, None
        qui = self.da_percorrere.pop(fn.qual, None)
        if self.livello >= MAX_CHIAMATE or self.tutto.in_corso(fn):
            return None, fn
        inizio = qui.copia() if qui is not None else self.tutto.definite_di(self, fn)
        inizio.fatti = dict(stato.fatti)
        parametri = [x for x in fn.params if x != "this"]
        inizio.nomi.update(dict.fromkeys(fn.params, IGNOTO))
        inizio.nomi.update(zip(parametri, valori, strict=False))
        c = self.tutto.percorri_con(self, fn, inizio, registra=self.registra and qui is not None)
        schemi_js.riporta_attese([st for _, _, st in c.ritorni] + ([c.finita] if c.finita is not None else []), stato)
        return c, fn

    def _chiamata_finta(self, f: ast.expr, valori: list[Valore], stato: Stato) -> tuple[ast.Call, Stato]:
        """`lista.map(Number)`: come `lista.map(x => Number(x))`."""
        dentro = stato.copia()
        nomi = [f"@a{i}" for i in range(len(valori[:1]))]
        dentro.nomi.update(zip(nomi, valori, strict=False))
        return ast.copy_location(ast.Call(f, [ast.copy_location(ast.Name(n, ast.Load()), f) for n in nomi], []), f), dentro

    def applica(self, f: ast.expr, valori: list[Valore], stato: Stato, e: ast.AST, **_) -> Valore:
        """Cio' che risponde la funzione `f` chiamata con quei valori."""
        c, fn = self._segui_funzione(f, valori, stato)
        if c is not None:
            risposte = [st.visto(v) for _, v, st in c.ritorni] + ([scritto("None")] if c.finita is not None else [])
            return IGNOTO if c.genera or not risposte or isinstance(c.funzione.node, ast.AsyncFunctionDef) else unione(risposte)
        if fn is not None or not self.nome_pieno(f, stato):
            return self.nuovo()
        chiamata, dentro = self._chiamata_finta(f, valori, stato)
        return self.val(chiamata, dentro)

    def _dopo_il_filtro(self, f: ast.expr, valore: Valore, stato: Stato, vero: bool) -> Stato | None:
        """Lo stato quando `f(valore)` risponde si' (o no); None se non puo' rispondere cosi'."""
        c, fn = self._segui_funzione(f, [valore, provato("numero")], stato)
        if c is not None:
            if c.genera or isinstance(fn.node, ast.AsyncFunctionDef):   # type: ignore[union-attr]
                return stato
            fini = [c.raffina(espr, st.copia(), vero) if espr is not None else (None if vero else st) for espr, _, st in c.ritorni]
            return unisci_stati([*fini, *([c.finita] if c.finita is not None and not vero else [])])
        if fn is not None or not (nome := self.nome_pieno(f, stato)) or nome == "Boolean":
            return stato
        chiamata, dentro = self._chiamata_finta(f, [valore], stato)
        return self.raffina(chiamata, dentro, vero)

    def passa_il_filtro(self, f: ast.expr, valore: Valore, stato: Stato, e: ast.AST) -> Valore:
        """Cio' che resta di un elemento quando `f` risponde si'."""
        dopo = self._dopo_il_filtro(f, valore, stato, True)
        return valore if dopo is None else dopo.visto(valore)

    def ogni_o_qualcuno(self, e: ast.Call, f: ast.Attribute, stato: Stato, *, vero: bool) -> None:
        """`x.every(ok)` si', `x.some(male)` no: vale per ogni elemento. `LISTA.some(k => k === x)` si': x e' uno di quelli."""
        ogni = (f.attr == "every") is vero
        elementi = self.val(f.value, stato)
        if ogni:
            chi = ("nato", -self.tutto.numero_nuovo(), "elemento")
            dopo = self._dopo_il_filtro(e.args[0], dato(chi), stato, vero)
            for p in (dopo.fatti.get((("dato", chi),), ()) if dopo is not None else ()):
                if p.come not in ("senza", "senza-testo"):
                    self.prova_su(f.value, Prova("elementi", p.motivi, interne=(p,)), stato)
            return
        if not all(isinstance(a, Elenco) for a in elementi):
            return
        dentro = unione([a.elementi for a in elementi if isinstance(a, Elenco)])
        if testi(dentro) is None:   # uno degli elementi, non si sa quale: di lui non resta niente
            dentro = unione([frozenset({a}) if isinstance(a, tuple) and testi(frozenset({a})) is not None else self.nuovo() for a in dentro])
        dopo = self._dopo_il_filtro(e.args[0], dentro, stato, vero)
        if dopo is not None:
            self._porta_i_fatti(Stato({}, dopo.fatti), stato)

    # -------------------------------------------------------------- espressioni
    def _e_operazione(self, e: ast.BinOp, stato: Stato) -> Valore:
        """`a + b`: una somma se sono due numeri, altrimenti i due testi uno dietro l'altro."""
        a, b = self.val(e.left, stato), self.val(e.right, stato)
        if all(self.lib.numerico(x) and not isinstance(x[0], str) for x in (*a, *b) if x):
            return provato("numero", *(m for x in (*a, *b) for p in x if isinstance(p, Dato) for q in p.prove[:1] for m in q.motivi))
        return concatena(libreria_js.testo_di(self, a), libreria_js.testo_di(self, b))

    def _e_unito(self, e: ast.JoinedStr, stato: Stato) -> Valore:
        return super()._e_unito(e, stato) if e.values else scritto("")

    # -------------------------------------------------------------- chiamate
    def _funzione_chiamata(self, e: ast.Call, nome: str | None, stato: Stato) -> Function | None:
        fn = self.tutto.funzione(nome) or self._metodo(e, stato)
        if fn is not None:
            return fn
        v = self.val(e.func, stato) if isinstance(e.func, (ast.Attribute, ast.Name, ast.Call)) else frozenset()
        a = next(iter(v)) if len(v) == 1 else None
        if not (isinstance(a, Oggetto) and a.tipo == "funzione"):
            return None
        if a.dati in self.cattura:   # la funzione avvolta da un'altra: qui viene chiamata davvero
            self.cattura[str(a.dati)].append((e, {}, stato.copia()))
            if not getattr(self.cattura, "tutte", False):
                return None
        return self.tutto.funzione(str(a.dati))

    def _e_chiamata(self, e: ast.Call, stato: Stato) -> Valore:
        if self._prossimo(e.func, stato):
            args = [self.val(a, stato) for a in e.args]
            if not args or args[0] == scritto("None"):
                self.tutto.va_avanti(stato)
            return IGNOTO
        nome = self.nome_pieno(e.func, stato) or ""
        fn = self._funzione_chiamata(e, nome, stato)
        if fn is not None:
            v = self._del_progetto(fn, e, stato)
        else:
            v = self.lib.chiama(self, e, nome, stato)
            if e.args and libreria_js.cambia_argomento(nome):
                self.dimentica_oggetto(e.args[0], stato)
            self._date_a_una_libreria(e, nome, stato)
        for x in (*e.args, *([e.func.value] if isinstance(e.func, ast.Attribute) else [])):
            self._lascia(x, stato)
        return v

    def _date_a_una_libreria(self, e: ast.Call, nome: str, stato: Stato) -> None:
        """Una lista data a una funzione che non si conosce puo' tornare diversa; `next` puo' essere chiamato quando vuole."""
        metodo = e.func.attr if isinstance(e.func, ast.Attribute) else ""
        for x in e.args:
            if self._prossimo(x, stato) and metodo != "catch":
                self.tutto.va_avanti(None)
            if isinstance(x, ast.Name) and any(isinstance(a, Elenco) for a in stato.nomi.get(x.id, ())) \
                    and not libreria_js.solo_legge(nome, metodo):
                stato.nomi[x.id] = IGNOTO

    def _prossimo(self, e: ast.expr, stato: Stato) -> bool:
        """`next`, la funzione che passa la richiesta a chi viene dopo."""
        return isinstance(e, ast.Name) and any(isinstance(a, Oggetto) and a.tipo == "prossimo" for a in stato.nomi.get(e.id, ()))

    def _del_progetto(self, fn: Function, e: ast.Call, stato: Stato) -> Valore:
        c = self.tutto.chiama(self, fn, e, stato)
        if c is None:   # troppo lontana: puo' aver fatto qualunque cosa
            if any(self._prossimo(x, stato) for x in e.args):
                self.tutto.va_avanti(None)
            for x in e.args:
                if any(isinstance(a, Oggetto) and a.tipo == RICHIESTA for a in self.val(x, stato)):
                    self.dimentica_oggetto(x, stato)
        if c is not None:   # cio' che la funzione ha scritto nella richiesta
            fini = [st for _, _, st in c.ritorni] + ([c.finita] if c.finita is not None else [])
            scritti = {n for st in fini for n in st.nomi if n.startswith("@") and n[1:].split(".")[0] in {"", *PARTI}}
            for n in scritti:
                stato.nomi[n] = unione([st.nomi.get(n, stato.nomi.get(n, IGNOTO)) for st in fini])
        return super()._del_progetto(fn, e, stato)

    # -------------------------------------------------------------- regole di express-validator
    def regole_in_fila(self, v: Valore) -> list[Valore]:
        """Una lista di regole (`[query("o").isIn(...), ...]`), una per una; vuota se e' altro."""
        a = next(iter(v)) if len(v) == 1 else None
        voci = a.elementi if isinstance(a, Elenco) and a.chiavi is None else ()
        if not voci or not all(isinstance(x, Oggetto) and x.tipo == "catena" for x in voci):
            return []
        return [frozenset({x}) for x in sorted(voci, key=lambda x: repr(x.dati))]

    def _i_per(self, s: ast.For, stato: Stato) -> Stato | None:
        """`for (const r of regole) await r.run(req)`: un giro per ogni regola."""
        regole = self.regole_in_fila(self.val(s.iter, stato)) if not s.orelse else []
        if not regole or any(isinstance(x, (ast.Break, ast.Continue)) for x in ast.walk(s)):
            return self._i_ciclo(s, stato)
        dopo: Stato | None = stato
        for r in regole:
            if dopo is not None:
                self.assegna(s.target, r, dopo)
                dopo = self.blocco(s.body, dopo)
        return dopo

    def e_joi(self) -> bool | None:
        """`schema.validate(x)`: con joi da' { error, value }, con yup una promessa. None se non si capisce."""
        def usate(moduli) -> set[str]:
            return {v.split(".")[0] for m in moduli for v in m.imports.values()} & {"joi", "yup"}
        trovate = usate([self.modulo]) or usate(self.an.modules.values())
        return None if len(trovate) != 1 else trovate == {"joi"}


_PIENI = {"funzione", "istanza", "schema", "schema-oggetto", "schema-lista", "regex", "indirizzo", "catena", "controllore", "campi", "data", "tupla"}


def _sempre(v: Valore) -> bool | None:
    """Come risponde un `if` su questo valore, quando e' certo: gli oggetti e le liste, anche vuote, valgono si'."""
    if v and all(isinstance(a, Elenco) or (isinstance(a, Oggetto) and a.tipo in _PIENI) for a in v):
        return True
    return False if v == scritto("None") else None


def _al_contrario(op: ast.cmpop) -> ast.cmpop:
    return {ast.Lt: ast.Gt, ast.Gt: ast.Lt, ast.LtE: ast.GtE, ast.GtE: ast.LtE}.get(type(op), type(op))()


def _numero_scritto(e: ast.expr) -> int | None:
    return int(e.value) if isinstance(e, ast.Constant) and type(e.value) in (int, float) and abs(e.value) < 2 else None


CamminoJs.istruzioni = {**Cammino.istruzioni, ast.For: CamminoJs._i_per, ast.AsyncFor: CamminoJs._i_per,
                        ast.FunctionDef: CamminoJs._i_funzione, ast.AsyncFunctionDef: CamminoJs._i_funzione}
CamminoJs.espressioni = {**Cammino.espressioni, ast.Name: CamminoJs._e_nome, ast.BinOp: CamminoJs._e_operazione,
                         ast.JoinedStr: CamminoJs._e_unito, ast.Call: CamminoJs._e_chiamata}
