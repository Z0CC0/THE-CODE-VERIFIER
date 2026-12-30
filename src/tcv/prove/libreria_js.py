"""Cosa provano le funzioni di JavaScript, di Node.js e delle librerie: Number() lascia solo numeri, path.basename solo un
nome di file, escape-html un testo innocuo in una pagina... Solo quelle scritte qui: di ogni altra non si sa niente.

Due differenze da Python contano per ogni regola:
- un parametro della richiesta puo' essere una lista (?n=a&n=b): `n.includes("..")` su una lista confronta gli elementi,
  quindi prova qualcosa solo se il dato e' di certo un testo (Dato.testo);
- path.join semplifica i ".." mentre unisce, quindi il suo risultato si puo' controllare con startsWith."""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING

from tcv.lingua import M_, Testo
from tcv.prove import espressioni, modelli_js, schemi_js
from tcv.prove.dominio import (
    GIUNTO,
    IGNOTO,
    RICHIESTA,
    SITO,
    Dato,
    Elenco,
    Oggetto,
    Prova,
    Stato,
    Valore,
    con_la_barra,
    concatena,
    conserva,
    dato,
    e_testo,
    elementi_di,
    inerte,
    pezzo_di_indirizzo,
    provato,
    prove_da_vietati,
    reso_testo,
    scritto,
    testi,
    testo_scritto,
    unione,
)
from tcv.prove.libreria import (
    _da_elenco,
    _inerte,
    _join,
    _risolvi,
    _sul_solo,
    _unisci_percorsi,
    numerico,
    parte_di_indirizzo,
)
from tcv.tools.flow_base import _class_end

if TYPE_CHECKING:
    from tcv.prove.javascript import CamminoJs

MAIUSCOLE_E_SPAZI = ("toLowerCase", "toUpperCase", "trim", "trimStart", "trimEnd", "toString", "toLocaleLowerCase")
TESTO, VERO_O_FALSO = "String", "Boolean"
STESSA_RADICE: set[str] = set()
FERMANO = {"process.exit", "process.abort", "process.kill", "next/navigation.notFound", "next/navigation.redirect"}
PARTI = {"query", "params", "body", "headers", "cookies", "signedCookies", "files", "file", "locals", "state"}
SEMPRE_TESTO = {"params", "headers"}   # Express: gli altri possono portare liste e oggetti
MUTANO = {"push", "unshift", "splice", "sort", "reverse", "fill", "set", "add", "delete", "clear", "pop", "shift", "copyWithin"}
CAMPI_NASCOSTI = ("Object.assign(this", "defineProperty(this")
COMPONGONO = ("join", "resolve", "normalize", "concat", "replace", "replaceAll")
_CAMBIANO = {"Object.assign", "Object.defineProperty", "Object.defineProperties", "Object.setPrototypeOf", "Reflect.set",
             "lodash.assign", "lodash.merge", "lodash.set", "lodash.defaults", "lodash.extend", "lodash.pull", "lodash.remove"}
_TESTI_DELLA_RICHIESTA = {"url", "originalUrl", "path", "ip", "method", "hostname", "protocol", "baseUrl"}

NUMERI = {"Number", "parseInt", "parseFloat", "Number.parseInt", "Number.parseFloat", "BigInt", "Date.parse", "Date.UTC",
          "lodash.toNumber", "lodash.toInteger", "lodash.parseInt", "lodash.clamp", "Math.floor", "Math.ceil", "Math.round",
          "Math.trunc", "Math.abs", "Math.min", "Math.max", "Math.sign", "Math.pow", "Math.sqrt"}
DEL_CODICE = {"Date.now", "Math.random", "crypto.randomUUID", "uuid.v4", "uuid.v1", "uuid.v7", "nanoid.nanoid", "nanoid",
              "uuid", "performance.now", "crypto.randomInt", "Boolean", "Array.isArray", "isNaN", "isFinite"}
DEL_PROGRAMMA = {"process.cwd", "os.tmpdir", "os.homedir", "electron.app.getPath", "electron.app.getAppPath",
                 "fs.mkdtempSync", "fs.promises.mkdtemp", "app-root-path.toString"}
_OGGETTI_DEL_PROGRAMMA = {"__dirname", "__filename", "process.env", "@meta.dirname", "@meta.filename", "@meta.url",
                          "process.execPath", "process.resourcesPath", "app-root-path"}
ESCAPE = {"escape-html": "html", "lodash.escape": "html", "he.encode": "html", "he.escape": "html",
          "html-escaper.escape": "html", "validator.escape": "html", "html-entities.encode": "html",
          "entities.encodeHTML": "html", "entities.escapeUTF8": "html", "@hapi/hoek.escapeHtml": "html",
          "sanitize-html": "html-pulito", "dompurify.sanitize": "html-pulito", "xss": "html-pulito",
          "xss.filterXSS": "html-pulito", "mysql2.escape": "sql", "mysql2.escapeId": "sql", "sqlstring.escape": "sql",
          "sqlstring.escapeId": "sql", "pg.escapeIdentifier": "sql", "pg.escapeLiteral": "sql", "pg-format.ident": "sql",
          "pg-format.literal": "sql", "shell-quote.quote": "shell", "shell-escape": "shell", "shescape.quote": "shell",
          "path.basename": "nome", "path.posix.basename": "nome", "path.win32.basename": "nome", "path.extname": "estensione",
          "sanitize-filename": "nome-pulito", "@sindresorhus/slugify": "slug",
          "lodash.escapeRegExp": "regex", "lodash.escaperegexp": "regex", "escape-string-regexp": "regex", "RegExp.escape": "regex",
          "regexp.escape": "regex"}
_DICE: dict[str, Callable[[str], Testo]] = {
    "html": lambda f: M_("{funzione} protegge i caratteri speciali dell'HTML", funzione=f),
    "html-pulito": lambda f: M_("{funzione} toglie dalla pagina cio' che si puo' eseguire", funzione=f),
    "sql": lambda f: M_("{funzione} protegge il nome per la query", funzione=f),
    "shell": lambda f: M_("{funzione} mette il dato fra virgolette: resta un solo argomento", funzione=f),
    "nome": lambda f: M_("{funzione} tiene solo il nome del file, senza cartelle", funzione=f),
    "estensione": lambda f: M_("{funzione} tiene solo l'estensione del file", funzione=f),
    "nome-pulito": lambda f: M_("{funzione} tiene solo un nome di file innocuo", funzione=f),
    "slug": lambda f: M_("{funzione} lascia solo lettere, cifre e trattini", funzione=f),
    "regex": lambda f: M_("{funzione} protegge i segni speciali delle espressioni regolari", funzione=f),
}
# isX(testo) della libreria validator e di express-validator: cosa e' provato quando rispondono si'.
CONTROLLI: dict[str, tuple[str, str]] = {
    "isInt": ("numero", ""), "isFloat": ("numero", ""), "isNumeric": ("numero", ""), "isDecimal": ("numero", ""),
    "isBoolean": ("elenco", ""), "isAlphanumeric": ("caratteri", ""), "isAlpha": ("caratteri", ""),
    "isUUID": ("caratteri", "-"), "isMongoId": ("caratteri", ""), "isHexadecimal": ("caratteri", ""),
    "isSlug": ("caratteri", "-_"), "isMD5": ("caratteri", ""), "isULID": ("caratteri", ""), "isPort": ("numero", ""),
}
_UNISCONO = {"path.join", "path.posix.join", "path.win32.join"}
_RISOLVONO = {"path.resolve", "path.posix.resolve", "path.win32.resolve"}
_SEMPLIFICANO = {"path.normalize", "path.posix.normalize", "fs.realpathSync", "fs.promises.realpath", "fs.realpathSync.native"}
_LEGGE_FILE_URL = {"url.fileURLToPath", "fileURLToPath"}
_MOTIVO_NUMERO = M_("{funzione}() lascia passare solo numeri")
_AFFERMANO = {"assert", "assert.ok", "assert.strict", "assert.strict.ok", "assert.strict.default", "tiny-invariant", "invariant",
              "http-assert"}
_UGUALI = {"assert.equal", "assert.strictEqual", "assert.strict.equal", "assert.strict.strictEqual"}


# ------------------------------------------------------------------ oggetti, attributi, elementi
def della_richiesta(parte: str, chiave: str) -> Valore:
    """req.query.nome: lo stesso dato ovunque lo si legga durante la richiesta."""
    return dato((RICHIESTA, parte, chiave), testo=parte in SEMPRE_TESTO or (parte == "" and chiave in _TESTI_DELLA_RICHIESTA))


def oggetto(c: CamminoJs, pieno: str, e: ast.AST) -> Valore | None:
    if pieno in _OGGETTI_DEL_PROGRAMMA or pieno.startswith("process.env."):
        return provato("programma")
    if pieno in ("path.sep", "path.posix.sep", "path.win32.sep"):
        return scritto("/")
    if pieno == "os.EOL":
        return scritto("\n")
    return None


def attributo(c: CamminoJs, e: ast.Attribute, base: Valore, stato: Stato) -> Valore:
    out = []
    for a in base:
        out.append(_attributo_di(c, e, a, base, stato))
    return unione(out)


def _attributo_di(c: CamminoJs, e: ast.Attribute, a, base: Valore, stato: Stato) -> Valore:
    nome = e.attr
    if isinstance(a, Oggetto):
        return _attributo_di_oggetto(c, e, a, stato)
    if isinstance(a, Elenco):
        if nome in ("length", "size"):
            return provato("numero")
        return _da_elenco(c, e, a, [nome]) if a.chiavi is not None else c.nuovo()
    d = a[0] if len(a) == 1 and isinstance(a[0], Dato) else None
    if d is None:
        return provato("numero") if nome == "length" else c.nuovo()
    if any(p.come == "programma" for p in d.prove):
        return provato("programma")
    if nome == "length" and (e_testo(d) or inerte(d) is not None):
        return provato("numero")
    if isinstance(d.chi, tuple) and d.chi[:1] == (RICHIESTA,):
        return c.legge_richiesta(d.chi[1], f"{d.chi[2]}.{nome}", stato)
    return c.campo(frozenset({a}), nome)


def _parte_nota(quale: str, t: str) -> str | None:
    """Un pezzo di un indirizzo scritto nel codice, com'e' in new URL(t)."""
    m = re.match(r"(?i)(https?)://(?:[^/?#@]*@)?([\w.-]+)(?::(\d+))?(?=[/?#]|$)", t)
    if m is None:
        return None
    schema, sito = m[1].lower(), m[2].lower()
    porta = "" if m[3] in (None, {"http": "80", "https": "443"}[schema]) else f":{m[3]}"
    return {"protocol": f"{schema}:", "hostname": sito, "host": sito + porta, "origin": f"{schema}://{sito}{porta}"}[quale]


_PARTI_NOTE = {"protocol", "hostname", "host", "origin"}


def _attributo_di_oggetto(c: CamminoJs, e: ast.Attribute, o: Oggetto, stato: Stato) -> Valore:
    nome = e.attr
    if o.tipo == RICHIESTA:
        return c.legge_richiesta(str(o.dati), nome, stato)
    if o.tipo == "campi" and isinstance(o.dati, tuple):
        return dict(o.dati).get(nome, IGNOTO)
    if o.tipo == "corrispondenza" and nome == "groups":
        return frozenset({Oggetto("gruppi", o.dati)})
    if o.tipo == "gruppi":
        return espressioni.gruppo(c, e, o, nome)
    if o.tipo == "risposta" and nome in ("locals", "req", "request"):
        return frozenset({Oggetto(RICHIESTA, "locals" if nome == "locals" else "")})
    if o.tipo == "indirizzo" and isinstance(o.dati, frozenset):
        return _parte_di_un_indirizzo(c, o, o.dati, nome)
    if o.tipo == "percorso-scomposto" and nome in ("base", "name", "ext"):
        return _sul_solo(c, e, "nome", M_("path.parse().{attributo} tiene solo il nome del file, senza cartelle", attributo=nome))
    if o.tipo in schemi_js.TIPI:
        return schemi_js.attributo(c, e, o)
    if o.tipo == "istanza":
        return c.tutto.attributo_di(str(o.dati), nome)
    if o.tipo == "tupla" and nome == "length":
        return provato("numero")
    return c.nuovo()


def _parte_di_un_indirizzo(c: CamminoJs, o: Oggetto, dati: Valore, nome: str) -> Valore:
    """`u.hostname`, `u.pathname`, `u.searchParams` di `u = new URL(...)`."""
    note = {_parte_nota(nome, t) for t in testi(dati) or [""]} if nome in _PARTI_NOTE else {None}
    if None not in note:
        return unione([scritto(str(x)) for x in note])
    if nome in SITO:
        return frozenset({Oggetto(nome, dati)})
    if nome == "pathname":
        return con_la_barra(pezzo_di_indirizzo("percorso-di", "", dati) or dato(None, testo=True), dati)
    if nome == "protocol":
        return frozenset({Oggetto("protocollo", dati)})
    if nome == "searchParams":
        return frozenset({Oggetto("parametri", c.tutto.numero_di(o))})
    return dati if nome == "href" else dato(None, testo=True)


def elemento(c: CamminoJs, e: ast.Subscript, base: Valore, chiave: Valore, stato: Stato) -> Valore:
    """`base[chiave]`, con la chiave calcolata."""
    nota = testi(chiave)
    out = []
    for a in base:
        if isinstance(a, Oggetto):
            out.append(_elemento_di_oggetto(c, e, a, chiave, nota, stato))
        elif isinstance(a, Elenco):
            out.append(_da_elenco(c, e, a, nota))
        elif isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and any(p.come == "programma" for p in a[0].prove):
            out.append(provato("programma"))
        elif isinstance(a, tuple) and a and all(isinstance(p, str) or inerte(p) is not None for p in a):
            out.append(provato("scritto"))   # una lettera di un testo del codice
        else:
            out.append(c.nuovo())
    return unione(out)


def _elemento_di_oggetto(c: CamminoJs, e: ast.Subscript, a: Oggetto, chiave: Valore, nota: list[str] | None, stato: Stato) -> Valore:
    if a.tipo == RICHIESTA:
        return c.legge_richiesta(str(a.dati), nota[0], stato) if nota and len(nota) == 1 else c.nuovo()
    if a.tipo == "campi" and nota and isinstance(a.dati, tuple):
        return unione([dict(a.dati).get(n, IGNOTO) for n in nota])
    if a.tipo == "tupla" and nota and isinstance(a.dati, tuple):
        return unione([a.dati[int(n)] if re.fullmatch(r"\d+", n) and int(n) < len(a.dati) else IGNOTO for n in nota])
    return espressioni.gruppo_scelto(c, e, a, chiave) if a.tipo in ("corrispondenza", "gruppi") else c.nuovo()


# ------------------------------------------------------------------ testo che ne compone altro
def testo_di(c: CamminoJs, v: Valore) -> Valore:
    """String(v): cio' che resta quando il valore finisce dentro un testo."""
    out = []
    for a in v:
        if isinstance(a, tuple):
            out.append(frozenset({tuple(reso_testo(p) if isinstance(p, Dato) else p for p in a)}))
        elif isinstance(a, Oggetto) and a.tipo == "indirizzo" and isinstance(a.dati, frozenset):
            out.append(a.dati)
        elif isinstance(a, Oggetto) and a.tipo in SITO:
            out.append(pezzo_di_indirizzo("sito-di", a.tipo, a.dati) or dato(None, testo=True))
        elif isinstance(a, Oggetto) and a.tipo in ("data", "regex") or isinstance(a, Elenco) and testi(a.elementi) is not None and (a.chiavi is None or testi(a.chiavi) is not None):
            out.append(provato("scritto"))
        else:
            out.append(dato(None, testo=True))
    return unione(out)


def con_formato(c: CamminoJs, v: Valore, formato: str, e: ast.AST) -> Valore:
    return testo_di(c, v)


def percento(c: CamminoJs, e: ast.BinOp, stato: Stato) -> Valore:
    return provato("numero")


# ------------------------------------------------------------------ chiamate
def chiama(c: CamminoJs, e: ast.Call, nome: str, stato: Stato) -> Valore:
    """Il risultato di una chiamata a una libreria, a una funzione del linguaggio o a un metodo."""
    base = c.val(e.func.value, stato) if isinstance(e.func, ast.Attribute) else None
    args = [c.val(a, stato) for a in e.args]
    if nome.startswith("@") and "/" not in nome:
        return _speciali(c, e, nome[1:], args, stato)
    if nome in c.an.classes:
        return c.tutto.costruisci(c, nome, e, args, {}, stato)
    sparsi = any(isinstance(a, ast.Starred) for a in e.args)
    for fa in (_numeri, _del_linguaggio, _escape, _percorsi, _indirizzi, _oggetti, modelli_js.chiama, schemi_js.chiama):
        trovato = fa(c, e, nome, args, stato) if not sparsi or fa in (_oggetti, schemi_js.chiama) else None
        if trovato is not None:
            return trovato
    if base is None or not isinstance(e.func, ast.Attribute):
        return c.nuovo()
    return _metodi(c, e, e.func.attr, base, args, stato)


def _speciali(c: CamminoJs, e: ast.Call, nome: str, args: list[Valore], stato: Stato) -> Valore:
    """Le funzioni con la chiocciola del traduttore."""
    if nome == "regex":
        return frozenset({Oggetto("regex", tuple((testi(a) or [""])[0] for a in args))})
    if nome == "numero":
        if all(numerico(a) for a in args[0]):
            return args[0]
        return _sul_solo(c, e, "numero", M_("il segno + davanti al dato lascia passare solo numeri"))
    if nome == "conto":
        return _sul_solo(c, e, "numero", M_("il risultato di un calcolo e' sempre un numero"))
    if nome in ("tipo", "istanza"):
        return provato("scritto")
    if nome == "se-nullo":
        pieni = args[0] - {("None",)}
        return args[0] if pieni == args[0] and _mai_vuoto(pieni) else unione([pieni, args[1]] if pieni else [args[1]])
    if nome == "sequenza":
        return args[-1]
    if nome == "scrivi":
        c.dimentica_oggetto(e.args[0], stato)
        return args[1]
    if nome == "chiavi":
        return frozenset({Elenco(a.chiavi) if isinstance(a, Elenco) and a.chiavi is not None else
                          Elenco(provato("scritto")) if isinstance(a, Elenco) else Elenco(IGNOTO) for a in args[0]})
    return IGNOTO


def _mai_vuoto(v: Valore) -> bool:
    return all(isinstance(a, tuple) and (testo_scritto(a) is not None or len(a) > 1) for a in v)


def _numeri(c: CamminoJs, e: ast.Call, nome: str, args: list[Valore], stato: Stato) -> Valore | None:
    if nome in NUMERI:
        if args and all(numerico(a) for a in args[0]):
            return args[0]
        return _sul_solo(c, e, "numero", M_("{funzione}() lascia passare solo numeri", funzione=nome))
    if nome in DEL_CODICE:
        return provato("scritto")
    if re.fullmatch(r"fs\.(?:promises\.)?readdir(?:Sync)?", nome) and len(args) == 1:
        m = c.perche(e, M_("e' uno dei nomi dei file che ci sono nella cartella"))
        return frozenset({Elenco(dato(next(iter(c.nuovo()))[0].chi, Prova("nome", (m,)), testo=True))})
    if nome in DEL_PROGRAMMA or (nome in _LEGGE_FILE_URL and args and c.affidabile(args[0])):
        return provato("programma")
    return None


def _del_linguaggio(c: CamminoJs, e: ast.Call, nome: str, args: list[Valore], stato: Stato) -> Valore | None:
    if nome == "String" and len(args) == 1:
        return testo_di(c, args[0])
    if nome == "Date":
        return frozenset({Oggetto("data")})
    if nome == "RegExp" and args:
        modello, opzioni = testi(args[0]), testi(args[1]) if len(args) > 1 else [""]
        if any(isinstance(a, Oggetto) and a.tipo == "regex" for a in args[0]) and len(args) == 1:
            return args[0]
        return frozenset({Oggetto("regex", (modello[0], opzioni[0]))}) if modello and opzioni and len(modello) == len(opzioni) == 1 \
            else c.nuovo()
    if nome == "JSON.stringify":
        return dato(None, testo=True)
    if nome in ("decodeURIComponent", "decodeURI", "unescape"):
        return args[0] if args and all(_inerte(a) for a in args[0]) else dato(None, testo=True)
    if nome in ("Promise.resolve", "structuredClone", "Object.freeze", "Object.seal", "Readonly") and args:
        return args[0]
    if nome == "Symbol":
        return provato("scritto")
    return None


def _escape(c: CamminoJs, e: ast.Call, nome: str, args: list[Valore], stato: Stato) -> Valore | None:
    """Le funzioni che rendono innocuo un testo per un tipo di uso."""
    if not args:
        return None
    if nome in ("encodeURIComponent", "querystring.escape"):
        if all(_inerte(a) for a in args[0]):
            return args[0]
        m = c.perche(e, M_("{funzione} codifica i caratteri speciali degli indirizzi, barre comprese", funzione=nome))
        return dato(next(iter(c.nuovo()))[0].chi, Prova("percento-js", (m,)), Prova("nome", (m,)), testo=True)
    if nome == "pg-format" and len(args) > 1:
        return _pg_format(c, e, args)
    come = ESCAPE.get(nome)
    if come is None:
        return None
    if come not in ("shell", "sql") and all(_inerte(a) for a in args[0]):
        return args[0]
    if come == "html-pulito" and len(args) > 1:
        return c.nuovo()  # etichette e attributi ammessi scelti a mano: non si giudica
    if come in ("nome", "estensione") and len(args) > 1 and testi(args[1]) is None:
        return c.nuovo()
    m = c.perche(e, _DICE[come](nome))
    d = next(iter(c.nuovo()))[0]
    prova = Prova("caratteri", (m,), "-") if come == "slug" else Prova("nome" if come == "estensione" else come, (m,))
    return frozenset({(replace(d, prove=(prova,), testo=True),)})


def _pg_format(c: CamminoJs, e: ast.Call, args: list[Valore]) -> Valore:
    """`format("... ORDER BY %I", colonna)`: %I e %L proteggono, %s no."""
    modello = testi(args[0])
    if modello is None or len(modello) != 1 or re.search(r"%\d", modello[0]):
        return c.nuovo()
    pezzi, usati = [], 1
    for x in re.split(r"(%[ILs%])", modello[0]):
        if not re.fullmatch(r"%[ILs]", x):
            pezzi.append(scritto("%" if x == "%%" else x))
            continue
        v = args[usati] if usati < len(args) else c.nuovo()
        usati += 1
        pezzi.append(_con_testo(v) if x == "%s" or all(_inerte(a) for a in v) else
                     dato(next(iter(c.nuovo()))[0].chi, Prova("sql", (c.perche(e, _DICE["sql"]("pg-format")),)), testo=True))
    return concatena(*pezzi)


# --- percorsi
def _solo_testi(v: Valore) -> Valore:
    """path.join e path.resolve si fermano con un errore se un pezzo non e' un testo: i controlli fatti con includes
    valgono come se lo fosse."""
    return _con_testo(frozenset(a if isinstance(a, tuple) else (Dato(),) for a in v))


def _con_testo(v: Valore) -> Valore:
    return frozenset(tuple(replace(p, testo=True) if isinstance(p, Dato) else p for p in a) if isinstance(a, tuple) else a for a in v)


def _percorsi(c: CamminoJs, e: ast.Call, nome: str, args: list[Valore], stato: Stato) -> Valore | None:
    if nome in _UNISCONO and args:
        pezzi: list[Valore] = []
        for i, a in enumerate(args):
            pezzi += [scritto("/"), _solo_testi(a)] if i else [_solo_testi(a)]
        return _con_testo(_risolvi(c, concatena(*pezzi)))
    if nome in _RISOLVONO:
        return _con_testo(_risolvi(c, _unisci_percorsi([_solo_testi(a) for a in args]))) if args else provato("programma")
    if nome in _SEMPLIFICANO and args:
        return _con_testo(_risolvi(c, _solo_testi(args[0])))
    if nome in ("path.dirname", "path.posix.dirname") and args and c.affidabile(args[0]):
        return provato("programma")
    if nome in ("path.parse", "path.posix.parse"):
        return frozenset({Oggetto("percorso-scomposto")})
    if nome in ("path.relative", "path.posix.relative") and len(args) == 2:
        return c.percorso_relativo(e, args[0], args[1])
    return None


# --- indirizzi
_ORIGINE = re.compile(r"(?i)^(https?://[^/\s?#@\\]+)(?:[/?#]|$)")


def _indirizzi(c: CamminoJs, e: ast.Call, nome: str, args: list[Valore], stato: Stato) -> Valore | None:
    if nome in ("URL", "url.URL") and args:
        if len(args) > 1 and all(isinstance(a, tuple) and a and isinstance(a[0], str) and re.match(r"/(?![/\\])[^\x00]", a[0])
                                 for a in args[0]):
            base = testi(args[1])   # new URL("/api/" + x, BASE): il sito e' quello di BASE
            origini = [m.group(1) for t in base or [] if (m := _ORIGINE.match(t))]
            if base and len(origini) == len(base):
                return concatena(unione([scritto(o) for o in origini]), args[0])
            if c.affidabile(args[1]):
                return concatena(provato("programma"), args[0])
        return frozenset({Oggetto("indirizzo", testo_di(c, args[0]))})
    if nome in ("URLSearchParams", "url.URLSearchParams"):
        return frozenset({Oggetto("parametri", c.tutto.numero_di(Oggetto("ricerca", args[0] if args else None)))})
    return None


# --- liste e oggetti
def _elenco_da(nome: str, a: Elenco) -> Elenco | None:
    """`Object.keys(a)`, `new Set(a)`; None se `nome` non e' una di queste."""
    if nome in ("Object.keys", "Reflect.ownKeys", "lodash.keys"):
        return Elenco(a.chiavi if a.chiavi is not None else IGNOTO)
    if nome in ("Object.values", "lodash.values"):
        return Elenco(a.elementi)
    if nome == "Object.entries":
        return Elenco(frozenset({Oggetto("tupla", (a.chiavi or IGNOTO, a.elementi or IGNOTO))}))
    return Elenco(a.elementi if a.chiavi is None else a.chiavi) if nome in ("Set", "Array.from", "lodash.uniq") else None


def _oggetti(c: CamminoJs, e: ast.Call, nome: str, args: list[Valore], stato: Stato) -> Valore | None:
    if args and (nome.startswith(("Object.", "Reflect.", "lodash.")) or len(e.args) == 1) and _elenco_da(nome, Elenco(IGNOTO)) is not None:
        return frozenset({(_elenco_da(nome, a) if isinstance(a, Elenco) else None) or Elenco(IGNOTO) for a in args[0]})
    if nome == "Map" and args:
        return frozenset({_mappa(a) for a in args[0]})
    if nome == "Array.from" and len(args) == 2:
        dentro = c.applica(e.args[1], [IGNOTO, provato("numero")], stato, e)
        return frozenset({Elenco(dentro)})
    if nome in ("Set", "Array", "Map", "Array.of"):
        return frozenset({Elenco(unione(args) if args and nome == "Array.of" else frozenset())})
    if nome == "Object.assign" and args:
        return frozenset({Elenco(IGNOTO, IGNOTO)})
    if nome in ("lodash.pick",) and len(args) > 1:
        return c.nuovo()
    return None


def _mappa(a) -> Elenco:
    """new Map([["nome", "n.nome"], ...]): chiavi e valori insieme, tutti scritti nel codice o niente."""
    if not isinstance(a, Elenco):
        return Elenco(IGNOTO, IGNOTO)
    dentro = [x.elementi if isinstance(x, Elenco) else unione([y for y in x.dati if isinstance(y, frozenset)])
              if isinstance(x, Oggetto) and x.tipo == "tupla" and isinstance(x.dati, tuple) else IGNOTO for x in a.elementi]
    tutti = unione(dentro) if dentro else frozenset()
    return Elenco(tutti, tutti)


# ------------------------------------------------------------------ metodi
def _corrispondenze(m: str, base: Valore, args: list[Valore]) -> Valore | None:
    """/(\\d+)/.exec(x), x.match(/.../), x.matchAll(/.../g): da qui si prendono i gruppi."""
    regex = base if m == "exec" else args[0]
    o = next(iter(regex)) if len(regex) == 1 else None
    if not (isinstance(o, Oggetto) and o.tipo == "regex" and isinstance(o.dati, tuple)):
        return None
    opzioni = o.dati[1] if len(o.dati) > 1 else ""
    if m == "match" and "g" in opzioni:   # con la g restituisce solo i testi trovati, senza i gruppi
        return None
    v = espressioni.corrispondenza(o.dati[0], not set(opzioni) - set("giuysd"))
    return espressioni.tutte(v) if m == "matchAll" else v


def _metodi(c: CamminoJs, e: ast.Call, m: str, base: Valore, args: list[Valore], stato: Stato) -> Valore:
    if m in ("exec", "match", "matchAll") and args and (trovata := _corrispondenze(m, base, args)) is not None:
        return trovata
    for fa in (_metodi_di_oggetto, _metodi_di_testo, _metodi_di_lista):
        trovato = fa(c, e, m, base, args, stato)
        if trovato is not None:
            return trovato
    if m in ("then",) and e.args:
        return c.applica(e.args[0], [base], stato, e)
    if m in ("catch", "finally"):
        return base
    return c.nuovo()


_LEGGONO_LA_RICHIESTA = {"get": "headers", "query": "query", "param": "params", "header": "headers"}


def _sui_parametri(c: CamminoJs, m: str, o: Oggetto, nome: str | None) -> Valore | None:
    """`u.searchParams.get("n")`: lo stesso testo ogni volta, finche' nessuno lo cambia."""
    if m in ("set", "append", "delete"):
        c.tutto.parametri_cambiati(o.dati)
        return provato("scritto")
    return dato(("parametro", o.dati, nome) if nome is not None else None, testo=True) if m == "get" else None


def _metodi_di_oggetto(c: CamminoJs, e: ast.Call, m: str, base: Valore, args: list[Valore], stato: Stato) -> Valore | None:
    if len(base) != 1 or not isinstance(o := next(iter(base)), Oggetto):
        return None
    nomi = testi(args[0]) if args else None
    nome = nomi[0] if nomi and len(nomi) == 1 else None
    if o.tipo == RICHIESTA and m in _LEGGONO_LA_RICHIESTA and args:   # Hono: c.req.query("n")
        return c.legge_richiesta(_LEGGONO_LA_RICHIESTA[m], nome.lower() if m == "get" else nome, stato) if nome is not None else c.nuovo()
    if o.tipo == "parametri":
        return _sui_parametri(c, m, o, nome) if args else None
    if o.tipo == "indirizzo" and m in ("toString", "toJSON") and isinstance(o.dati, frozenset):
        return o.dati
    if o.tipo == "data":
        return provato("numero" if m.startswith(("get", "value")) else "scritto")
    if o.tipo == "regex" and m == "test":
        return provato("scritto")
    if o.tipo in schemi_js.TIPI:
        return schemi_js.metodo(c, e, m, o, args, stato)
    return None


_STESSE = {"toLowerCase", "toUpperCase", "trim", "trimStart", "trimEnd", "toString", "toLocaleLowerCase", "toLocaleUpperCase",
           "normalize", "valueOf"}
_PEZZI = {"slice", "substring", "substr", "at", "charAt"}
_DI_NUMERO = {"toFixed", "toPrecision", "charCodeAt", "codePointAt", "indexOf", "lastIndexOf", "search", "localeCompare",
              "findIndex", "getTime"}
_TIENE = ("caratteri", "nome", "html", "percento", "percento-js", "interno")


def _metodi_di_testo(c: CamminoJs, e: ast.Call, m: str, base: Valore, args: list[Valore], stato: Stato) -> Valore | None:
    if any(isinstance(a, (Elenco, Oggetto)) for a in base):
        return None
    if m in ("replace", "replaceAll") and len(args) == 2:
        return _replace(c, e, m, base, args, stato)
    if m in _DI_NUMERO:
        return provato("numero")
    if m in ("hasOwnProperty", "includes", "startsWith", "endsWith", "test"):
        return provato("scritto")
    if m in _STESSE:
        if m == "toString" and args and not all(numerico(a) for a in base):
            return c.nuovo()
        return testo_di(c, base) if m in ("toString", "valueOf") else _stesso_testo(c, base)
    if m == "split" or m in _PEZZI:
        return _a_pezzi(m, base)
    if m in ("padStart", "padEnd") and (len(args) < 2 or testi(args[1]) is not None):
        return base if all(_inerte(a) for a in base) else c.nuovo()
    if m == "concat":
        return concatena(testo_di(c, base), *(testo_di(c, a) for a in args))
    if m == "repeat" and testi(base) is not None:
        return provato("scritto")
    return None


def _a_pezzi(m: str, base: Valore) -> Valore:
    if m in _PEZZI:
        return base if all(_inerte(a) for a in base) and len(base) == 1 else _con_testo(conserva(base, ("caratteri", "nome")))
    if testi(base) is not None:
        return frozenset({Elenco(provato("scritto"))})
    provati = all(len(a) == 1 and (isinstance(a[0], str) or a[0].prove) for a in base)
    return frozenset({Elenco(conserva(base, ("caratteri", "nome")) if provati else dato(None, testo=True))})


def _stesso_testo(c: CamminoJs, base: Valore) -> Valore:
    """toLowerCase(), trim(): le prove restano; di un dato libero nasce un dato nuovo, che e' di certo un testo."""
    if len(base) == 1 and isinstance(a := next(iter(base)), tuple) and len(a) == 1 and isinstance(a[0], Dato) and not a[0].prove:
        return _con_testo(c.nuovo())
    return _con_testo(conserva(base, (*_TIENE, "senza")))


def _replace(c: CamminoJs, e: ast.Call, m: str, base: Valore, args: list[Valore], stato: Stato) -> Valore:
    """`x.replace(/</g, "&lt;")`, `x.replace(/[^a-z]/gi, "")`. Senza la g cambia solo la prima volta: non prova niente."""
    modello = _tolto_ovunque(m, next(iter(args[0]))) if len(args[0]) == 1 else None
    if modello is not None and testi(args[1]) in (["\\$&"], ["\\$1"]) and _tutti_i_segni(modello):
        prova = Prova("regex", (c.perche(e, _DICE["regex"]("replace")),))
        return base if all(_inerte(a) for a in base) else dato(next(iter(c.nuovo()))[0].chi, prova, testo=True)
    nuovi = _messi_al_posto(c, e.args[1], args[1], modello, stato) if modello is not None else None
    if modello is None or nuovi is None:
        return dato(None, testo=True)
    motivo = c.perche(e, M_("i caratteri {modello} vengono tolti o sostituiti con replace", modello=modello[:40]))
    messi = {x for t in nuovi for x in t}
    speciali = {x for x in messi if not x.isalnum()}
    prove = [p if p.come == "senza" else replace(p, come="caratteri", simboli="".join(sorted({*p.simboli, *speciali})))
             for p in prove_da_vietati(modello, motivo) if _resta(p, messi, ("caratteri", "numero"))]
    return unione(_dopo_replace(c, a, messi, prove) for a in base)


def _dopo_replace(c: CamminoJs, a, messi: set[str], prove: list[Prova]) -> Valore:
    """Uno dei valori possibili del testo, dopo la sostituzione."""
    if _inerte(a):
        return frozenset({a}) if testo_scritto(a) is None else provato("scritto")
    vecchie = [p for x in a if isinstance(x, Dato) for p in x.prove] if len(a) == 1 else []
    tiene = [p for p in vecchie if _resta(p, messi, ("caratteri", "nome"))]
    return dato(next(iter(c.nuovo()))[0].chi, *dict.fromkeys([*tiene, *prove]), testo=True)


def _tutti_i_segni(modello: str) -> bool:
    """`[.*+?^${}()|[\\]\\\\]`: la classe tiene tutti i segni che in un'espressione regolare hanno un senso."""
    classe = modello[1:-1] if modello.startswith("([") and modello.endswith("])") else modello
    if not classe.startswith("[") or _class_end(classe, 0) != len(classe) - 1:
        return False
    try:
        return all(re.fullmatch(classe, x) for x in ".*+?^${}()|[]\\")
    except re.error:
        return False


def _resta(p: Prova, messi: set[str], forme: tuple[str, ...]) -> bool:
    """La prova vale ancora con quei caratteri messi al posto di altri."""
    if p.come == "senza":
        return len(p.simboli) == 1 and p.simboli not in messi
    return p.come in forme and all(x.isalnum() or x in "_-" for x in messi)


def _tolto_ovunque(m: str, cerca) -> str | None:
    """Il modello di cio' che replace toglie, se lo toglie tutte le volte."""
    if isinstance(cerca, Oggetto) and cerca.tipo == "regex" and isinstance(cerca.dati, tuple):
        return cerca.dati[0] if len(cerca.dati) > 1 and "g" in cerca.dati[1] else None
    t = testo_scritto(cerca) if isinstance(cerca, tuple) else None
    return re.escape(t) if t is not None and m == "replaceAll" and len(t) == 1 else None


def _messi_al_posto(c: CamminoJs, e: ast.expr, v: Valore, modello: str, stato: Stato) -> list[str] | None:
    """I testi che prendono il posto di cio' che si toglie; None se non si conoscono."""
    diretti = testi(v)
    if diretti is not None:
        return None if any("$" in x for x in diretti) else diretti
    if not any(isinstance(a, Oggetto) and a.tipo == "funzione" for a in v):
        return None
    tolti = re.findall(r"\\?(.)", modello[1:-1]) if modello.startswith("[") else [modello[-1:]]
    risposta = c.applica(e, [unione([scritto(x) for x in tolti])], stato, e, valori_degli_oggetti=True)
    out = []
    for a in risposta:
        if not isinstance(a, tuple) or not all(isinstance(p, str) or any(q.come == "numero" for q in p.prove) for p in a):
            return None
        out.append("".join(p if isinstance(p, str) else "0" for p in a))
    return out


_CON_FUNZIONE = {"map", "flatMap", "filter", "find", "findLast", "forEach", "some", "every", "reduce", "sort", "toSorted"}


def _metodi_di_lista(c: CamminoJs, e: ast.Call, m: str, base: Valore, args: list[Valore], stato: Stato) -> Valore | None:
    if m in _CON_FUNZIONE and e.args:
        return _con_funzione(c, e, m, base, stato)
    elenchi = [a for a in base if isinstance(a, Elenco)]
    if len(elenchi) != len(base):
        return None
    elementi = unione([a.elementi for a in elenchi]) if any(a.elementi for a in elenchi) else frozenset()
    if m == "fill":
        return frozenset({Elenco(args[0] if args else IGNOTO)})
    if m in ("push", "unshift", "add", "set", "splice") and isinstance(e.func, ast.Attribute):
        nuovi = [elementi_di(v) if isinstance(x, ast.Starred) else v for x, v in zip(e.args, args, strict=True)]
        c.aggiungi(e.func.value, unione(nuovi) if nuovi else IGNOTO, stato)
        return provato("scritto")
    if m == "join":
        separatore = args[0] if args else scritto(",")
        return _join(c, separatore, frozenset({Elenco(elementi)}))
    if m in ("get", "at", "pop", "shift", "find"):
        presi = [_da_elenco(c, e, a, testi(args[0]) if args and m == "get" else None) for a in elenchi]
        return unione([*presi, scritto("None")])
    if m in ("slice", "concat", "reverse", "toReversed", "flat", "values", "keys", "with"):
        return frozenset({Elenco(_rimessi_in_fila(m, elenchi, elementi, args))})
    if m in ("indexOf", "findIndex", "includes", "has", "hasOwnProperty", "delete"):
        return provato("scritto")
    return None


def _rimessi_in_fila(m: str, elenchi: list[Elenco], elementi: Valore, args: list[Valore]) -> Valore:
    if m == "keys" and any(a.chiavi is not None for a in elenchi):
        return unione([a.chiavi or IGNOTO for a in elenchi])
    altri = [a.elementi if isinstance(a, Elenco) else frozenset({a}) for v in args for a in v] if m == "concat" else []
    return unione([elementi, *altri]) if altri or elementi else frozenset()


def _con_funzione(c: CamminoJs, e: ast.Call, m: str, base: Valore, stato: Stato) -> Valore:
    """`lista.map(f)`, `lista.filter(f)`: f riceve un elemento alla volta."""
    if regole := c.regole_in_fila(base):   # regole.map(r => r.run(req)): si eseguono tutte
        return frozenset({Elenco(unione([c.applica(e.args[0], [r, provato("numero")], stato, e) for r in regole]))}) \
            if m in ("map", "forEach") else c.nuovo()
    ogni = c._fresco(elementi_di(frozenset(replace(a, chiavi=None) if isinstance(a, Elenco) else a for a in base)))
    if m in ("map", "flatMap"):
        v = c.applica(e.args[0], [ogni, provato("numero")], stato, e)
        return frozenset({Elenco(elementi_di(v) if m == "flatMap" and any(isinstance(a, Elenco) for a in v) else v)})
    if m in ("filter", "find", "findLast"):
        rimasto = c.passa_il_filtro(e.args[0], ogni, stato, e)
        return frozenset({Elenco(rimasto)}) if m == "filter" else unione([rimasto, scritto("None")])
    if m in ("reduce", "sort", "toSorted"):
        c.applica(e.args[0], [IGNOTO, ogni if m == "reduce" else IGNOTO], stato, e)
        return c.nuovo() if m == "reduce" else base
    c.applica(e.args[0], [ogni, provato("numero")], stato, e)
    return provato("scritto")


# ------------------------------------------------------------------ controlli
def da_confronto(nome: str | None, e: ast.Call) -> bool:
    """Una funzione che da' null quando il controllo non passa (match, exec, find)."""
    return isinstance(e.func, ast.Attribute) and e.func.attr in ("match", "exec")


def dopo(c: CamminoJs, e: ast.Call, nome: str, stato: Stato) -> Stato | None:
    """Lo stato dopo una chiamata fatta per conto suo; None se da li' non si torna (process.exit, ctx.throw)."""
    if nome in FERMANO:
        return None
    if nome in _AFFERMANO and e.args:
        return c.raffina(e.args[0], stato, True)
    if nome in _UGUALI and len(e.args) >= 2:
        uguali = ast.copy_location(ast.Compare(e.args[0], [ast.Eq()], [e.args[1]]), e)
        return c.raffina(uguali, stato, True)
    if isinstance(e.func, ast.Attribute) and e.func.attr in ("throw", "assert"):
        base = c.val(e.func.value, stato)
        if any(isinstance(a, Oggetto) and a.tipo == RICHIESTA and a.dati == "ctx" for a in base):
            return None if e.func.attr == "throw" else c.raffina(e.args[0], stato, True) if e.args else stato
    return stato


_CIFRE = {"Number.isInteger", "Number.isFinite", "Number.isSafeInteger", "isFinite", "lodash.isNumber", "lodash.isInteger",
          "lodash.isFinite"}
_HA_LA_CHIAVE = {"Object.hasOwn", "lodash.has", "Object.prototype.hasOwnProperty.call"}


def controlla(c: CamminoJs, e: ast.Call, nome: str, stato: Stato) -> None:
    """Il controllo ha detto di si': cosa si sa adesso."""
    if nome in _CIFRE and e.args:
        c.prova_su(e.args[0], Prova("numero", (c.perche(e, M_("controllato con {funzione}: e' un numero", funzione=nome)),)), stato)
    elif nome in _HA_LA_CHIAVE and len(e.args) == 2:
        c.nell_elenco(e.args[1], e.args[0], e, stato, chiavi=True)
    elif nome.startswith("validator.") and e.args:
        _con_validator(c, e, nome.removeprefix("validator."), stato)
    elif nome in ("uuid.validate",) and e.args:
        c.prova_su(e.args[0], Prova("caratteri", (c.perche(e, M_("controllato con {funzione}", funzione=nome)),), "-"), stato)
    elif schemi_js.controlla(c, e, stato):
        return
    elif isinstance(e.func, ast.Attribute):
        _metodo_che_controlla(c, e, e.func, stato)


def _con_validator(c: CamminoJs, e: ast.Call, m: str, stato: Stato) -> None:
    if m in CONTROLLI and len(e.args) <= 2:
        come, simboli = CONTROLLI[m]
        c.prova_su(e.args[0], Prova(come, (c.perche(e, M_("controllato con {funzione}", funzione=f"validator.{m}")),), simboli), stato)
    elif m == "isIn" and len(e.args) == 2:
        c.nell_elenco(e.args[0], e.args[1], e, stato)
    elif m == "matches" and len(e.args) == 2:
        _modello(c, e, c.val(e.args[1], stato), e.args[0], stato)


def _metodo_che_controlla(c: CamminoJs, e: ast.Call, f: ast.Attribute, stato: Stato) -> None:
    if not e.args:
        return
    base = c.val(f.value, stato)
    if f.attr in ("test", "exec", "match"):
        modello, soggetto = (c.val(e.args[0], stato), f.value) if f.attr == "match" else (base, e.args[0])
        _modello(c, e, modello, soggetto, stato)
        for a in modello if len(modello) == 1 else ():
            if isinstance(a, Oggetto) and a.tipo == "regex" and isinstance(a.dati, tuple) and "m" not in a.dati[1] \
                    and (ammessi := protocolli_del_modello(a.dati[0])):
                c.solo_protocolli(soggetto, ammessi, e, stato)
    elif f.attr in ("includes", "has", "hasOwnProperty") and all(isinstance(a, Elenco) for a in base):
        c.nell_elenco(e.args[0], f.value, e, stato, chiavi=f.attr != "includes")
    elif f.attr == "startsWith":
        comincia_con(c, e, f, stato)
    elif f.attr == "endsWith" and parte_di_indirizzo(base):
        finali = testi(c.val(e.args[0], stato))
        if finali and all(re.match(r"\.[\w-]+(?:\.[\w-]+)+$", x) for x in finali):
            m = c.perche(e, M_("controllato che finisca con {finale}", finale=", ".join(finali)))
            c._sito_controllato(f.value, base, Prova("elenco", (m,)), stato)
    elif f.attr in ("every", "some"):
        c.ogni_o_qualcuno(e, f, stato, vero=True)


def solo_legge(nome: str, metodo: str) -> bool:
    """La funzione di libreria non cambia le liste che riceve."""
    return nome not in _CAMBIANO and (nome.partition(".")[0] in _SOLO_LETTURA or metodo in _METODI_CHE_LEGGONO)


_SOLO_LETTURA = {"Object", "Array", "JSON", "console", "path", "Set", "Map", "Number", "String", "Boolean", "zod", "joi", "yup", "fs", "child_process",
                 "express-validator", "ajv", "axios", "fetch", "crypto", "util", "pg-format", "mysql2", "validator"}
_METODI_CHE_LEGGONO = {"query", "execute", "run", "all", "get", "prepare", "raw", "json", "send", "render", "includes", "has", "concat", "status",
                       "compile", "validate", "log", "info", "warn", "error", "debug", "isIn", "map", "filter", "every", "some", "find", "forEach"}


def cambia_argomento(nome: str) -> bool:
    """Object.assign(x, ...) e simili modificano il primo argomento."""
    return nome in _CAMBIANO


def senza_il_modello(c: CamminoJs, e: ast.AST, regex: Valore, soggetto: ast.expr, stato: Stato) -> None:
    """L'espressione regolare non trova niente nel testo."""
    for a in regex if len(regex) == 1 else ():
        if isinstance(a, Oggetto) and a.tipo == "regex" and isinstance(a.dati, tuple) and not set(a.dati[1]) - set("iu"):
            m = c.perche(e, M_("rifiutato se l'espressione regolare {modello} trova qualcosa", modello=a.dati[0][:60]))
            for p in prove_da_vietati(a.dati[0], m):
                c.prova_su(soggetto, p, stato)


def smentita(c: CamminoJs, e: ast.Call, nome: str, stato: Stato) -> None:
    """Il controllo ha detto di no: cosa si sa adesso."""
    if nome in ("isNaN", "Number.isNaN", "lodash.isNaN") and e.args:
        c.non_e_nan(e, nome, stato)
    elif nome in ("path.isAbsolute", "path.posix.isAbsolute") and e.args:
        c.pezzo_di_relativo(e.args[0], "assoluto", stato)
    elif isinstance(e.func, ast.Attribute) and e.args:
        f = e.func
        if f.attr == "some":
            c.ogni_o_qualcuno(e, f, stato, vero=False)
            return
        if f.attr == "test":
            senza_il_modello(c, e, c.val(f.value, stato), e.args[0], stato)
            return
        if f.attr == "match":
            senza_il_modello(c, e, c.val(e.args[0], stato), f.value, stato)
            return
        cercati = testi(c.val(e.args[0], stato)) or []
        if f.attr == "startsWith" and cercati == [".."]:
            c.pezzo_di_relativo(f.value, "inizio", stato)
        elif f.attr == "includes" and len(cercati) == 1:
            senza_il_testo(c, e, f.value, cercati[0], stato)


def senza_il_testo(c: CamminoJs, dove: ast.AST, soggetto: ast.expr, cercato: str, stato: Stato) -> None:
    """`!nome.includes("..")`: vale se `nome` e' un testo; su una lista confronterebbe gli elementi."""
    if cercato not in ("..", "/", "\\", "."):
        return
    v = c.val(soggetto, stato)
    di_testo = all(isinstance(a, tuple) and all(isinstance(p, str) or e_testo(p) for p in a) for a in v)
    m = c.perche(dove, M_("rifiutato se contiene «{testo}»", testo=cercato))
    c.prova_su(soggetto, Prova("senza" if di_testo else "senza-testo", (m,), cercato), stato)


def _modello(c: CamminoJs, e: ast.Call, regex: Valore, soggetto: ast.expr, stato: Stato) -> None:
    o = next(iter(regex)) if len(regex) == 1 else None
    if not (isinstance(o, Oggetto) and o.tipo == "regex" and isinstance(o.dati, tuple)):
        return
    modello, opzioni = o.dati[0], o.dati[1] if len(o.dati) > 1 else ""
    m = c.perche(e, M_("controllato con l'espressione regolare {modello}", modello=modello[:60]))
    for p in espressioni.prove_da_modello(modello, not set(opzioni) - set("giuysd"), False, m):
        c.prova_su(soggetto, p, stato)


_INIZIO_CON_PROTOCOLLO = re.compile(r"\^(?:\(\?:)?(https?\??|\(\?:https?\??\)):\)?(?:\\?/)*")


def protocolli_del_modello(modello: str) -> list[str]:
    """`^https?:\\/\\/`: i protocolli che lascia passare."""
    m = _INIZIO_CON_PROTOCOLLO.match(modello)
    if m is None or "|" in modello:
        return []
    return ["http:", "https:"] if "s?" in m.group(1) else ["https:"] if "s" in m.group(1) else ["http:"]


def tutti_in(*_) -> None:
    """In JavaScript due insiemi non si confrontano con <= o con -."""


def comincia_con(c: CamminoJs, e: ast.Call, f: ast.Attribute, stato: Stato) -> None:
    """`p.startsWith(BASE + path.sep)` con p passato da path.join o path.resolve; `u.startsWith("https://sito.it/")`."""
    inizio = c.val(e.args[0], stato)
    scritti = testi(inizio) if all(isinstance(a, tuple) for a in inizio) else None
    if scritti and all(re.match(r"(?i)https?://[^/\s?#@\\]+/", x) for x in scritti):
        m = c.perche(e, M_("controllato che cominci con {inizio}", inizio=", ".join(scritti)[:80]))
        c.prova_su(f.value, Prova("host", (m,), "https" if all(x.lower().startswith("https:") for x in scritti) else ""), stato)
        return
    if scritti and all(re.match(r"(?i)https?:", x) for x in scritti):
        c.solo_protocolli(f.value, sorted({x.split(":")[0].lower() + ":" for x in scritti}), e, stato)
        return
    chiuso = all(isinstance(a, tuple) and a and isinstance(a[-1], str) and a[-1][-1:] in ("/", "\\", GIUNTO) for a in inizio)
    if chiuso and c.affidabile(inizio):
        c.dentro(f.value, e.args[0], e, stato)


def caratteri_ammessi(c: CamminoJs, test: ast.expr, lettera: str, stato: Stato, vero: bool) -> str | None:
    return None
