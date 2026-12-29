"""Gli schemi di validazione delle librerie JavaScript: zod, joi, yup, express-validator, ajv (e gli schemi di Fastify).

Uno schema e' un valore come gli altri (`Oggetto`), costruito mentre si percorre il codice: `z.enum(["a", "b"])` sa che
cio' che lascia passare e' uno di quei valori. Quando i dati superano lo schema, ogni campo porta le sue prove. Dove la
libreria restituisce i dati anche se non vanno bene (joi, express-validator), le prove arrivano solo dopo il controllo
dell'errore: restano da parte finche' una condizione le conferma (Cammino.sospesi).

Un campo di cui lo schema dice solo «testo» resta un dato qualunque: z.string() non protegge niente."""

from __future__ import annotations

import ast
from typing import TYPE_CHECKING

from tcv.lingua import M_
from tcv.prove.dominio import (
    IGNOTO,
    RICHIESTA,
    Dato,
    Elenco,
    Oggetto,
    Prova,
    Stato,
    Valore,
    dato,
    prova_da_modello,
    testi,
)

if TYPE_CHECKING:
    from tcv.prove.javascript import CamminoJs

# "schema": un campo; "schema-oggetto": i campi; "catena": una regola di express-validator; "controllore": la funzione di ajv.
TIPI = {"schema", "schema-oggetto", "schema-lista", "esito-schema", "esito-joi", "catena", "esito-catena", "esito-richiesta", "controllore", "ajv"}
_NUMERICI = {"number", "bigint", "boolean", "date", "bool", "int", "int32", "uint32", "int64", "uint64", "float32", "float64", "nan"}
_CON_FORMA = {forma: segni for segni, forme in {
    "": ("cuid", "cuid2", "ulid", "hex", "alphanum"), "-": ("uuid", "uuidv4", "uuidv7", "guid"), "_": ("token",),
    "-_": ("nanoid", "base64url"), "-:.+": ("datetime", "iso")}.items() for forma in forme}
_INNOCUI = {"min", "max", "length", "nonempty", "optional", "nullable", "nullish", "required", "describe", "brand", "readonly",
            "openapi", "meta", "label", "note", "description", "message", "messages", "error", "strict", "integer", "int", "positive",
            "nonnegative", "negative", "finite", "safe", "gt", "gte", "lt", "lte", "greater", "less", "multipleOf", "multiple",
            "defined", "nonNullable", "notRequired", "typeError", "insensitive", "lowercase", "uppercase", "toLowerCase",
            "toUpperCase", "trim", "example", "unknown", "passthrough", "strip", "catchall", "noUnknown", "options", "prefs",
            "preferences", "ensure", "bail", "withMessage", "exists", "notEmpty", "isString", "isLength", "toInt",
            "toFloat", "toBoolean", "toDate", "escape_", "ltrim", "rtrim", "stripLow", "single", "default", "empty", "allow", "refine_"}
_APRONO = {"transform", "preprocess", "catch", "custom", "failover", "external", "alter", "when", "customSanitizer", "not",
           "if", "blacklist", "whitelist", "unescape", "replace", "truncate", "convert", "cast", "or", "lazy"}
# Campi della richiesta controllati da express-validator, secondo la funzione che li sceglie.
_CATENE = {"body": ("body",), "query": ("query",), "param": ("params",), "cookie": ("cookies",), "header": ("headers",),
           "check": ("query", "body", "params")}
_LIBRERIE = {"zod", "joi", "yup", "@hapi/joi", "zod/v4"}


def _schema(prove: tuple[Prova, ...] = (), *, aperto: bool = False) -> Valore:
    """Lo schema di un campo. `aperto`: puo' cambiare il valore o accettarne altri, quindi non prova niente."""
    return frozenset({Oggetto("schema", (prove, aperto))})


def _dentro_schema(v: Valore) -> tuple[tuple[Prova, ...], bool] | None:
    o = next(iter(v)) if len(v) == 1 else None
    return o.dati if isinstance(o, Oggetto) and o.tipo == "schema" and isinstance(o.dati, tuple) else None


def _campo(v: Valore) -> Valore:
    """Il valore di un campo che ha superato lo schema."""
    if (s := _dentro_schema(v)) is not None:
        return dato(None, *s[0]) if not s[1] else IGNOTO
    o = next(iter(v)) if len(v) == 1 else None
    if isinstance(o, Oggetto) and o.tipo == "schema-oggetto":
        return frozenset({Oggetto("campi", tuple((k, _campo(x)) for k, x in o.dati or ()))}) if isinstance(o.dati, tuple) else IGNOTO
    if isinstance(o, Oggetto) and o.tipo == "schema-lista" and isinstance(o.dati, frozenset):
        return frozenset({Elenco(_campo(o.dati))})
    return IGNOTO


# ------------------------------------------------------------------ costruire uno schema
def chiama(c: CamminoJs, e: ast.Call, nome: str, args: list[Valore], stato: Stato) -> Valore | None:
    libreria, _, resto = nome.partition(".")
    if libreria in _LIBRERIE and resto:
        return _costruisci(c, e, resto, args)
    if libreria == "express-validator":
        if resto in _CATENE and args:
            return _catena(c, e, _CATENE[resto], args[0])
        if resto == "validationResult":
            return frozenset({Oggetto("esito-richiesta")})
        if resto == "matchedData":
            return _dati_validati(stato)
    if libreria in ("ajv", "ajv/dist/2020", "ajv/dist/jtd") and not resto:
        return frozenset({Oggetto("ajv")})
    return None


def _costruisci(c: CamminoJs, e: ast.Call, resto: str, args: list[Valore]) -> Valore:
    """z.enum([...]), z.object({...}), Joi.string(), z.coerce.number()."""
    ultimo = resto.split(".")[-1]
    if ultimo in ("object", "strictObject", "looseObject", "interface"):
        return _di_oggetto(args[0] if args else frozenset({Elenco(frozenset(), frozenset())}))
    if ultimo in ("array", "tuple", "set"):
        return frozenset({Oggetto("schema-lista", args[0])}) if ultimo == "array" and args else _schema(aperto=True)
    if ultimo in ("enum", "nativeEnum", "literal", "valid", "equal"):
        return _fra_questi(c, e, args)
    if ultimo in ("union", "discriminatedUnion"):
        return _uno_di(args[-1]) if args else _schema(aperto=True)
    if ultimo in _NUMERICI:
        return _schema((Prova("numero", (c.perche(e, M_("lo schema accetta solo numeri, date o vero e falso")),)),))
    if ultimo in _CON_FORMA:
        return _schema((_formato(c, e, ultimo),))
    return _schema(aperto=ultimo not in ("string", "text", "email", "url", "any", "unknown", "mixed", "templateLiteral"))


def _formato(c: CamminoJs, e: ast.AST, nome: str) -> Prova:
    return Prova("caratteri", (c.perche(e, M_("lo schema accetta solo il formato {formato}", formato=nome)),), _CON_FORMA[nome])


def _di_oggetto(v: Valore) -> Valore:
    a = next(iter(v)) if len(v) == 1 else None
    if isinstance(a, Oggetto) and a.tipo == "schema-oggetto":
        return v
    return frozenset({Oggetto("schema-oggetto", a.campi)}) if isinstance(a, Elenco) else _schema(aperto=True)


def _fra_questi(c: CamminoJs, e: ast.AST, args: list[Valore]) -> Valore:
    """Solo i valori scritti: z.enum(LISTA), Joi.valid("a", "b"), yup.oneOf([...])."""
    for v in args:
        for a in v:
            if not (testi(a.elementi) is not None if isinstance(a, Elenco) else testi(frozenset({a})) is not None):
                return _schema(aperto=True)
    if not args:
        return _schema(aperto=True)
    return _schema((Prova("elenco", (c.perche(e, M_("lo schema accetta solo i valori di un elenco fisso")),)),))


def _uno_di(v: Valore) -> Valore:
    """z.union([A, B]): vale cio' che e' provato in tutti."""
    schemi = [_dentro_schema(frozenset({x})) for a in v if isinstance(a, Elenco) for x in a.elementi]
    if not schemi or any(s is None or s[1] or not s[0] for s in schemi):
        return _schema(aperto=True)
    motivi = tuple(dict.fromkeys(m for s in schemi if s for p in s[0] for m in p.motivi))
    if all(any(p.come in ("numero", "elenco") for p in s[0]) for s in schemi if s):
        return _schema((Prova("elenco", motivi),))
    return _schema(aperto=True)


# ------------------------------------------------------------------ i metodi di uno schema
def attributo(c: CamminoJs, e: ast.Attribute, o: Oggetto) -> Valore:
    if o.tipo in ("schema", "schema-oggetto", "schema-lista"):
        return frozenset({o}) if e.attr in ("shape", "element") else IGNOTO
    if o.tipo == "esito-schema" and isinstance(o.dati, tuple):     # S.safeParse(x).data: se non va bene, data non c'e'
        if e.attr in ("data", "output"):
            return o.dati[1]
        return dato(("se-vero", o.dati[0])) if e.attr == "success" else dato(("se-falso", o.dati[0])) if e.attr == "error" else IGNOTO
    if o.tipo == "esito-joi" and isinstance(o.dati, tuple):
        if e.attr == "value":
            return o.dati[1]
        if e.attr == "error":
            return dato(("se-falso", o.dati[0]))
    return IGNOTO


def metodo(c: CamminoJs, e: ast.Call, m: str, o: Oggetto, args: list[Valore], stato: Stato) -> Valore | None:
    if o.tipo == "ajv":
        return frozenset({Oggetto("controllore", _json_schema(c, e, args[0]))}) if m == "compile" and args else IGNOTO
    if o.tipo == "catena" and isinstance(o.dati, tuple):
        return _continua_catena(c, e, m, o, args, stato)
    if o.tipo not in ("schema", "schema-oggetto", "schema-lista"):
        return IGNOTO
    solo = frozenset({o})
    if m in ("parse", "parseAsync", "validateSync", "validateAsync", "validate", "safeParse", "safeParseAsync", "attempt") and e.args:
        return _applica(c, e, m, solo, args, stato)
    if o.tipo == "schema-oggetto":
        return _cambia_oggetto(m, o, args)
    if m == "array":
        return frozenset({Oggetto("schema-lista", solo)})
    if o.tipo == "schema-lista":
        return solo if m in _INNOCUI else _schema(aperto=True)
    return _cambia_campo(c, e, m, o, args, stato)


def _cambia_oggetto(m: str, o: Oggetto, args: list[Valore]) -> Valore:
    campi = dict(o.dati) if isinstance(o.dati, tuple) else {}
    if m in ("extend", "merge", "keys", "append", "concat", "safeExtend", "shape") and args:
        altro = _di_oggetto(args[0])
        a = next(iter(altro))
        if isinstance(a, Oggetto) and a.tipo == "schema-oggetto" and isinstance(a.dati, tuple):
            return frozenset({Oggetto("schema-oggetto", tuple({**campi, **dict(a.dati)}.items()))})
        return _schema(aperto=True)
    if m in _INNOCUI or m in ("partial", "pick", "omit", "required", "deepPartial", "superRefine", "refine", "and", "or", "with", "without",
                              "xor", "oxor", "nand", "camelCase"):
        return frozenset({o}) if m not in ("or", "and") or not args else frozenset({o}) if m == "and" else _schema(aperto=True)
    return _schema(aperto=True)


def _cambia_campo(c: CamminoJs, e: ast.Call, m: str, o: Oggetto, args: list[Valore], stato: Stato) -> Valore:
    prove, aperto = o.dati if isinstance(o.dati, tuple) else ((), True)
    nuove = _stringono(c, e, m, args)
    if nuove is not None:
        return _schema((*prove, *nuove), aperto=aperto)
    if m == "refine" and e.args and not prove:
        libero = c.nuovo()
        passato = c.passa_il_filtro(e.args[0], libero, stato, e)
        return _schema(next(iter(passato))[0].prove if len(passato) == 1 and isinstance(next(iter(passato)), tuple) else (), aperto=aperto)
    if m == "pipe" and args:
        return args[0] if _dentro_schema(args[0]) else _schema(aperto=True)
    if m == "default" and args and testi(args[0]) is None:
        return _schema(aperto=True)
    if m == "allow":
        return frozenset({o}) if all(testi(a) is not None for a in args) else _schema(aperto=True)
    return frozenset({o}) if m in _INNOCUI or m == "refine" else _schema(aperto=True)


def _stringono(c: CamminoJs, e: ast.Call, m: str, args: list[Valore]) -> tuple[Prova, ...] | None:
    """Le prove che aggiunge `.valid("a", "b")`, `.regex(/.../)`, `.uuid()`; None se il metodo fa altro."""
    if m in ("enum", "valid", "oneOf", "literal", "equal"):
        nuovo = _dentro_schema(_fra_questi(c, e, args if m != "oneOf" else args[:1]))
        return nuovo[0] if nuovo else ()
    if m in ("regex", "pattern", "matches") and args:
        p = _da_regex(c, e, args[0])
        return (p,) if p is not None else ()
    return (_formato(c, e, m),) if m in _CON_FORMA else None


def _da_regex(c: CamminoJs, e: ast.AST, v: Valore) -> Prova | None:
    a = next(iter(v)) if len(v) == 1 else None
    if not (isinstance(a, Oggetto) and a.tipo == "regex" and isinstance(a.dati, tuple)):
        return None
    m = c.perche(e, M_("lo schema controlla con l'espressione regolare {modello}", modello=a.dati[0][:60]))
    return prova_da_modello(a.dati[0], not set(a.dati[1]) - set("giuysd"), False, m)


# ------------------------------------------------------------------ i dati superano lo schema
def _applica(c: CamminoJs, e: ast.Call, m: str, schema: Valore, args: list[Valore], stato: Stato) -> Valore:
    validato = _campo(schema)
    joi = c.e_joi() if m == "validate" else False
    if joi is None or (not joi and m.endswith(("Async", "validate")) and id(e) not in c.attese):
        return IGNOTO   # una promessa che nessuno aspetta non ha controllato niente
    if joi:   # Joi restituisce il valore anche quando non va bene: vale solo se non c'e' errore
        n = c.tutto.numero_nuovo()
        libero, fatti = _da_confermare(validato, n)
        c.tutto.sospesi[n] = [*fatti, *_fatti_sul_grezzo(args[0], schema)]
        return frozenset({Oggetto("esito-joi", (n, libero))})
    grezzi = _fatti_sul_grezzo(args[0], schema)
    if m.startswith("safeParse"):
        n = c.tutto.numero_nuovo()
        c.tutto.sospesi[n] = grezzi
        return frozenset({Oggetto("esito-schema", (n, validato))})
    for k, p in grezzi:
        c.tutto.aggiungi_fatto(stato, k, p)
    return validato


def _da_confermare(validato: Valore, n: int) -> tuple[Valore, list[tuple[tuple, Prova]]]:
    """I campi come dati riconoscibili ma senza prove, e le prove da dare a ognuno quando il controllo passa."""
    fatti: list[tuple[tuple, Prova]] = []
    o = next(iter(validato)) if len(validato) == 1 else None
    if isinstance(o, tuple) and len(o) == 1 and isinstance(o[0], Dato):
        chi = ("nato", -n, "")
        return dato(chi), [((("dato", chi),), p) for p in o[0].prove]
    if not (isinstance(o, Oggetto) and o.tipo == "campi" and isinstance(o.dati, tuple)):
        return IGNOTO, []
    campi = []
    for nome, v in o.dati:
        a = next(iter(v)) if len(v) == 1 else None
        if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and a[0].prove:
            chi = ("nato", -n, nome)
            campi.append((nome, dato(chi)))
            fatti += [((("dato", chi),), p) for p in a[0].prove]
        else:
            campi.append((nome, IGNOTO))
    return frozenset({Oggetto("campi", tuple(campi))}), fatti


def _fatti_sul_grezzo(v: Valore, schema: Valore) -> list[tuple[tuple, Prova]]:
    """`S.parse(req.query)`: anche req.query.ordine, letto direttamente, ha superato il controllo."""
    o = next(iter(v)) if len(v) == 1 else None
    s = next(iter(schema)) if len(schema) == 1 else None
    if not isinstance(s, Oggetto):
        return []
    if isinstance(o, tuple):
        return _fatti_sul_dato(o[0].chi, schema, s) if len(o) == 1 and isinstance(o[0], Dato) and o[0].chi is not None else []
    if isinstance(o, Elenco) and s.tipo == "schema-oggetto" and isinstance(s.dati, tuple):   # S.parse({ query: req.query })
        campi = dict(o.campi)
        return [f for nome, x in s.dati if nome in campi for f in _fatti_sul_grezzo(campi[nome], x)]
    if isinstance(o, Oggetto) and o.tipo == RICHIESTA and s.tipo == "schema-oggetto":
        if o.dati:
            return fatti_di_parte(str(o.dati), "", s)
        return [f for parte, x in s.dati or () for f in fatti_di_parte(parte, "", next(iter(x)) if len(x) == 1 else None)]
    return []


def _fatti_sul_dato(chi, schema: Valore, s: Oggetto) -> list[tuple[tuple, Prova]]:
    if s.tipo == "schema":
        campo = _dentro_schema(schema)
        return [((("dato", chi),), p) for p in campo[0]] if campo and not campo[1] else []
    if s.tipo == "schema-oggetto" and isinstance(chi, tuple) and chi[0] == RICHIESTA:
        return fatti_di_parte(chi[1], f"{chi[2]}.", s)
    return []


def fatti_di_parte(parte: str, davanti: str, s) -> list[tuple[tuple, Prova]]:
    if not (isinstance(s, Oggetto) and s.tipo == "schema-oggetto" and isinstance(s.dati, tuple)):
        return []
    out = []
    for nome, x in s.dati:
        campo = _dentro_schema(x)
        if campo and not campo[1]:
            out += [((("dato", (RICHIESTA, parte, davanti + nome)),), p) for p in campo[0]]
        elif campo is None and len(x) == 1:
            out += fatti_di_parte(parte, f"{davanti}{nome}.", next(iter(x)))
    return out


# ------------------------------------------------------------------ express-validator
def _catena(c: CamminoJs, e: ast.Call, parti: tuple[str, ...], v: Valore) -> Valore:
    nomi = [t for a in v for t in (testi(a.elementi) if isinstance(a, Elenco) else testi(frozenset({a}))) or []]
    return frozenset({Oggetto("catena", (parti, tuple(nomi), (), False))})


def _continua_catena(c: CamminoJs, e: ast.Call, m: str, o: Oggetto, args: list[Valore], stato: Stato) -> Valore:
    from tcv.prove.libreria_js import CONTROLLI
    if m == "run":
        in_attesa(stato, fatti_della_catena(o))
        return frozenset({Oggetto("esito-catena", o.dati)}) if id(e) in c.attese else IGNOTO
    parti, nomi, prove, aperta = o.dati  # type: ignore[misc]
    if m in CONTROLLI:
        come, simboli = CONTROLLI[m]
        prove = (*prove, Prova(come, (c.perche(e, M_("controllato con {funzione}", funzione=f"express-validator {m}")),), simboli))
    elif m in ("isIn", "equals") and args:
        nuovo = _dentro_schema(_fra_questi(c, e, args[:1]))
        prove = (*prove, *(nuovo[0] if nuovo else ()))
    elif m == "matches" and args:
        p = _da_regex(c, e, args[0])
        prove = (*prove, p) if p is not None else prove
    elif m in _APRONO or m not in _INNOCUI | {"trim", "escape", "isEmail", "isURL", "isISO8601", "isDate", "isArray", "isObject", "isJSON", "normalizeEmail"}:
        aperta = True
    return frozenset({Oggetto("catena", (parti, nomi, prove, aperta))})


def fatti_della_catena(o: Oggetto) -> list[tuple[tuple, Prova]]:
    """Le prove sui campi della richiesta, che valgono quando validationResult(req) non ha errori."""
    if o.tipo != "catena" or not isinstance(o.dati, tuple) or o.dati[3]:
        return []
    parti, nomi, prove, _ = o.dati
    return [((("dato", (RICHIESTA, parte, nome)),), p) for parte in parti for nome in nomi for p in prove]


def _dati_validati(stato: Stato) -> Valore:
    """matchedData(req): solo i campi controllati."""
    campi: dict[str, tuple[Prova, ...]] = {}
    for k, p in _in_attesa(stato):
        nome = k[0][1][2]
        campi[nome] = (*campi.get(nome, ()), p)
    return frozenset({Oggetto("campi", tuple((n, dato(None, *p)) for n, p in sorted(campi.items())))}) if campi else IGNOTO


def _in_attesa(stato: Stato) -> tuple:
    v = stato.nomi.get("@validati", frozenset())
    return tuple(f for a in (v if len(v) == 1 else ()) if isinstance(a, Oggetto) and isinstance(a.dati, tuple) for f in a.dati)


def in_attesa(stato: Stato, fatti: list[tuple[tuple, Prova]]) -> None:
    """Una regola di express-validator messa prima della rotta: varra' se qualcuno guarda validationResult."""
    if fatti:
        stato.nomi["@validati"] = frozenset({Oggetto("validati", (*_in_attesa(stato), *fatti))})


def riporta_attese(fini: list[Stato], stato: Stato) -> None:
    """Le regole eseguite dentro una funzione passata a map: valgono anche per chi l'ha chiamata."""
    comuni = [f for f in (_in_attesa(fini[0]) if fini else ()) if all(f in _in_attesa(x) for x in fini)]
    in_attesa(stato, [f for f in comuni if f not in _in_attesa(stato)])


# ------------------------------------------------------------------ JSON Schema: ajv, Fastify
def _json_schema(c: CamminoJs, e: ast.AST, v: Valore) -> Valore:
    """{type: "object", properties: {...}} scritto nel codice, come uno schema di campi."""
    a = next(iter(v)) if len(v) == 1 else None
    if not isinstance(a, Elenco):
        return _schema(aperto=True)
    campi = dict(a.campi)
    if "properties" in campi:
        p = next(iter(campi["properties"])) if len(campi["properties"]) == 1 else None
        return frozenset({Oggetto("schema-oggetto", tuple((n, _json_schema(c, e, x)) for n, x in p.campi))}) if isinstance(p, Elenco) \
            else _schema(aperto=True)
    prove: list[Prova] = []
    tipo = testi(campi.get("type", IGNOTO)) or []
    if tipo and set(tipo) <= {"integer", "number", "boolean"}:
        prove.append(Prova("numero", (c.perche(e, M_("lo schema accetta solo numeri, date o vero e falso")),)))
    if "enum" in campi:
        nuovo = _dentro_schema(_fra_questi(c, e, [campi["enum"]]))
        prove += nuovo[0] if nuovo else ()
    modello = testi(campi.get("pattern", IGNOTO)) or []
    if len(modello) == 1:
        m = c.perche(e, M_("lo schema controlla con l'espressione regolare {modello}", modello=modello[0][:60]))
        trovata = prova_da_modello(modello[0], True, False, m)
        prove += [trovata] if trovata is not None else []
    if testi(campi.get("format", IGNOTO)) == ["uuid"]:
        prove.append(_formato(c, e, "uuid"))
    return _schema(tuple(prove))


PARTI_FASTIFY = {"querystring": "query", "query": "query", "params": "params", "body": "body", "headers": "headers"}


def fatti_di_fastify(c: CamminoJs, e: ast.AST, opzioni: Valore) -> list[tuple[tuple, Prova]]:
    """{ schema: { querystring: {...} } } di una rotta Fastify: la richiesta che non lo rispetta non arriva alla funzione."""
    a = next(iter(opzioni)) if len(opzioni) == 1 else None
    schema = dict(a.campi).get("schema") if isinstance(a, Elenco) else None
    s = next(iter(schema)) if schema and len(schema) == 1 else None
    if not isinstance(s, Elenco):
        return []
    out = []
    for nome, v in s.campi:
        if nome in PARTI_FASTIFY:
            gia_schema = len(v) == 1 and isinstance(a := next(iter(v)), Oggetto) and a.tipo == "schema-oggetto"
            fatto = v if gia_schema else _json_schema(c, e, v)
            out += fatti_di_parte(PARTI_FASTIFY[nome], "", next(iter(fatto)))
    return out


# ------------------------------------------------------------------ controlli
def _fatti_dell_esito(a: Oggetto, stato: Stato):
    if a.tipo == "esito-richiesta":
        return _in_attesa(stato)
    return fatti_della_catena(Oggetto("catena", a.dati)) if a.tipo == "esito-catena" else ()


def controlla(c: CamminoJs, e: ast.Call, stato: Stato) -> bool:
    """`validationResult(req).isEmpty()` e `valida(req.body)` con valida = ajv.compile(...): il controllo e' passato."""
    if isinstance(e.func, ast.Attribute) and e.func.attr == "isEmpty" and len(v := c.val(e.func.value, stato)) == 1:
        a = next(iter(v))
        for k, p in _fatti_dell_esito(a, stato) if isinstance(a, Oggetto) else ():
            c.tutto.aggiungi_fatto(stato, k, p)
        return True
    if isinstance(e.func, ast.Attribute) and e.func.attr in ("isValid", "isValidSync") and e.args:
        if e.func.attr == "isValidSync" or id(e) in c.attese:
            for k, p in _fatti_sul_grezzo(c.val(e.args[0], stato), c.val(e.func.value, stato)):
                c.tutto.aggiungi_fatto(stato, k, p)
        return True
    if isinstance(e.func, ast.Attribute) and e.func.attr != "validate":
        return False
    v = c.val(e.func, stato) if not isinstance(e.func, ast.Attribute) else frozenset()
    o = next(iter(v)) if len(v) == 1 else None
    if isinstance(o, Oggetto) and o.tipo == "controllore" and isinstance(o.dati, frozenset) and e.args:
        for k, p in _fatti_sul_grezzo(c.val(e.args[0], stato), o.dati):
            c.tutto.aggiungi_fatto(stato, k, p)
        return True
    return False
