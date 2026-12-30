"""Moduli e schemi che controllano la richiesta campo per campo, in Python: i moduli di Django, i serializer di Django
REST framework, WTForms, JSON Schema. (Pydantic e marshmallow stanno in python.py.)

Django e REST framework danno solo valori gia' controllati (`cleaned_data`, `validated_data`). WTForms invece da' il
valore anche quando non va bene: vale solo dopo `validate()`."""

from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING

from tcv.lingua import M_
from tcv.prove.dominio import (
    IGNOTO,
    RICHIESTA,
    Dato,
    Elenco,
    Motivo,
    Oggetto,
    Prova,
    Stato,
    Valore,
    dato,
    prova_da_modello,
    provato,
    testi,
    testo_scritto,
    unione,
)
from tcv.tools.flow_base import Class, _dotted

if TYPE_CHECKING:
    from tcv.prove.cammino import Cammino
    from tcv.prove.python import ProvePython

_NUMERI = {"IntegerField", "FloatField", "DecimalField", "BooleanField", "NullBooleanField", "UUIDField", "DateField",
           "DateTimeField", "TimeField", "DurationField", "DateTimeLocalField", "MonthField", "IntegerRangeField"}
_SCELTE = {"ChoiceField", "SelectField", "RadioField"}
_PULITI = {"cleaned_data", "validated_data"}
_CAMBIANO = {"update", "pop", "setdefault", "clear"}
_VALIDATORI_JSON = ("Draft3Validator", "Draft4Validator", "Draft6Validator", "Draft7Validator", "Draft201909Validator",
                    "Draft202012Validator")


_RISCRITTI = re.compile(r"\b(?:cleaned|validated)_data\s*(?:\[[^\]\n]*\]\s*=(?!=)|\.(?:update|setdefault|pop|clear)\()")


def famiglia(p: ProvePython, cls: str) -> str | None:
    """"django" (anche REST framework) o "wtforms", se la classe e' un modulo di quella libreria."""
    for c in p._stirpe(cls):
        for b in c.bases:
            testa, _, resto = (_dotted(b) or "").partition(".")
            nome = p.nome_di_modulo(c.module, testa, resto) or ""
            if nome.startswith(("django.forms.", "rest_framework.serializers.")):
                return "django"
            if nome.startswith(("wtforms.", "flask_wtf.")):
                return "wtforms"
    return None


def campi(p: ProvePython, cls: str, *, grezzi: bool = False) -> tuple[tuple[str, Valore], ...]:
    """campo -> cosa puo' valere dopo il controllo. `grezzi`: senza i metodi clean_x e validate_x scritti a mano."""
    chiave = (cls, "<modulo grezzo>" if grezzi else "<modulo>", False)
    if chiave not in p._attributi:
        p._attributi[chiave] = IGNOTO
        out: dict[str, Valore] = {}
        if _senza_sorprese(p, cls):
            for c in reversed(p._stirpe(cls)):
                for s in c.node.body if c.node is not None else ():
                    if isinstance(s, ast.Assign) and isinstance(s.value, ast.Call) and isinstance(s.targets[0], ast.Name):
                        nome = s.targets[0].id
                        out[nome] = _campo(p, c, nome, s.value) if not _scelte_altrove(p, c, nome) else IGNOTO
            if not grezzi:
                out = {n: _dopo_il_metodo(p, cls, n, v) for n, v in out.items()}
        p._attributi[chiave] = frozenset({Oggetto("campi", tuple(out.items()))})
    a = next(iter(p._attributi[chiave]))
    return a.dati if isinstance(a, Oggetto) and isinstance(a.dati, tuple) else ()


def _senza_sorprese(p: ProvePython, cls: str) -> bool:
    """Nessuno cambia i valori dopo il controllo (un metodo, una vista), nessun __init__ cambia i campi."""
    if any(_RISCRITTI.search(p.sorgenti.get(rel, "")) for rel in p.vicini(p.an.classes[cls].module)):
        return False
    for nome in ("clean", "validate", "to_internal_value", "run_validation", "process", "__init__"):
        fn = p.an.method(cls, nome)
        if fn is None:
            continue
        if nome in ("to_internal_value", "run_validation", "process"):
            return False
        for n in ast.walk(fn.node):
            if (isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del))) or (
                    isinstance(n, ast.Attribute) and (n.attr in _CAMBIANO or (nome == "__init__" and n.attr in ("fields", "choices")))):
                return False
            if nome != "__init__" and isinstance(n, ast.Return) and isinstance(n.value, (ast.Dict, ast.DictComp, ast.BinOp)):
                return False
    return True


def _scelte_altrove(p: ProvePython, c: Class, nome: str) -> bool:
    """`form.fields["ordina"].choices = ...`, `form.ordina.choices = ...`: le scelte non sono quelle scritte li'."""
    return any("fields[" in r or ".choices" in r or "setattr" in r for r in p._righe_con(c.module, nome))


def _dopo_il_metodo(p: ProvePython, cls: str, nome: str, v: Valore) -> Valore:
    """clean_nome (Django) e validate_nome (REST framework) restituiscono il valore che si usera'."""
    for metodo in (f"clean_{nome}", f"validate_{nome}"):
        fn = p.an.method(cls, metodo)
        if fn is None or famiglia(p, cls) != "django":
            continue
        dentro = p.PERCORSO(p, fn.module, fn, registra=False, livello=2)
        inizio = Stato({n: IGNOTO for n in fn.params})
        if fn.params:
            inizio.nomi[fn.params[0]] = frozenset({Oggetto("modulo", (cls, 0, True))})
        if len(fn.params) > 1:
            inizio.nomi[fn.params[1]] = _riconoscibile(v, cls, nome)
        fine = dentro.blocco(fn.node.body, inizio)
        v = unione([x for _, x, _ in dentro.ritorni]) if dentro.ritorni and fine is None and not dentro.genera else IGNOTO
    return v


def _riconoscibile(v: Valore, cls: str, nome: str) -> Valore:
    return dato(("modulo", cls, 0, nome)) if v == IGNOTO else v


def _campo(p: ProvePython, c: Class, nome: str, e: ast.Call) -> Valore:
    tipo = (_dotted(e.func) or "").split(".")[-1]
    m = Motivo(M_("il modulo {modulo} controlla il campo {nome}", modulo=c.qual.rsplit(".", 1)[-1], nome=nome), c.module.path, e.lineno)
    opzioni = {k.arg: k.value for k in e.keywords}
    if tipo in _NUMERI:
        return provato("numero", m)
    if tipo in ("MultipleChoiceField", "SelectMultipleField") and _scelte(p, c, e, opzioni):
        return frozenset({Elenco(provato("elenco", m))})
    if tipo in _SCELTE and _scelte(p, c, e, opzioni):
        return provato("elenco", m)
    prove = [Prova("caratteri", (m,), "-_")] if tipo == "SlugField" and "allow_unicode" not in opzioni else []
    if tipo == "RegexField":
        prove += _modello(p, c, opzioni.get("regex", e.args[0] if e.args else None), m)
    regole = opzioni.get("validators", e.args[1] if len(e.args) > 1 else None)
    for r in regole.elts if isinstance(regole, (ast.List, ast.Tuple)) else ():
        prove += _regola(p, c, r, m)
    return dato(("modulo", c.qual, 0, nome), *prove) if prove else IGNOTO


def _regola(p: ProvePython, c: Class, r: ast.expr, m: Motivo) -> list[Prova]:
    """RegexValidator (Django), Regexp e AnyOf (WTForms)."""
    if not isinstance(r, ast.Call):
        return []
    quale = (_dotted(r.func) or "").split(".")[-1]
    opzioni = {k.arg: k.value for k in r.keywords}
    if quale in ("RegexValidator", "Regexp") and not opzioni.keys() & {"flags", "inverse_match"} and len(r.args) < 2:
        return _modello(p, c, opzioni.get("regex", r.args[0] if r.args else None), m)
    if quale == "AnyOf" and (valori := opzioni.get("values", r.args[0] if r.args else None)) is not None and _tutto_scritto(_vale(p, c, valori)):
        return [Prova("elenco", (m,))]
    return []


def _modello(p: ProvePython, c: Class, e: ast.expr | None, m: Motivo) -> list[Prova]:
    scritti = testi(_vale(p, c, e)) if e is not None else None
    trovata = prova_da_modello(scritti[0], True, False, m) if scritti and len(scritti) == 1 else None
    return [trovata] if trovata is not None else []


def _vale(p: ProvePython, c: Class, e: ast.expr) -> Valore:
    return p.PERCORSO(p, c.module, None, registra=False).val(e, Stato())


def _scelte(p: ProvePython, c: Class, e: ast.Call, opzioni: dict) -> bool:
    """`choices=[("nome", "Nome"), ...]` scritte nel codice."""
    if "validate_choice" in opzioni or "coerce" in opzioni:
        return False
    scelte = opzioni.get("choices", e.args[0] if e.args else None)
    return scelte is not None and _tutto_scritto(_vale(p, c, scelte))


def _tutto_scritto(v: Valore) -> bool:
    return bool(v) and all(testo_scritto(a) is not None or (isinstance(a, Elenco) and _tutto_scritto(a.elementi)) or (
        isinstance(a, Oggetto) and a.tipo == "tupla" and isinstance(a.dati, tuple) and all(_tutto_scritto(x) for x in a.dati)) for a in v)


# ------------------------------------------------------------------ nel percorso di una funzione
def attributo(c: Cammino, o: Oggetto, nome: str) -> Valore | None:
    """`form.cleaned_data`, `serializer.validated_data`, `form.ordina` (WTForms)."""
    cls, numero, grezzi = o.dati  # type: ignore[misc]
    if famiglia(c.tutto, cls) == "django":
        return frozenset({Oggetto("campi", campi(c.tutto, cls, grezzi=grezzi))}) if nome in _PULITI else None
    v = dict(campi(c.tutto, cls)).get(nome)
    if v is None:
        return None
    numeri = all(isinstance(a, tuple) and all(isinstance(x, Dato) and any(p.come == "numero" for p in x.prove) for x in a) for a in v)
    return frozenset({Oggetto("campo-di-modulo", v if numeri else dato(("modulo", cls, numero, nome)))})


def convalida(c: Cammino, e: ast.Call, stato: Stato) -> bool:
    """`form.validate_on_submit()` di WTForms ha detto di si'; `validatore.is_valid(dati)` di JSON Schema."""
    if not isinstance(e.func, ast.Attribute):
        return False
    if e.func.attr == "is_valid" and len(e.args) == 1:
        return _con_validatore(c, e.func.value, e.args[0], stato)
    if e.func.attr not in ("validate", "validate_on_submit"):
        return False
    v = c.val(e.func.value, stato)
    o = next(iter(v)) if len(v) == 1 else None
    if not isinstance(o, Oggetto) or o.tipo != "modulo" or famiglia(c.tutto, o.dati[0]) != "wtforms":  # type: ignore[index]
        return False
    cls, numero, _ = o.dati  # type: ignore[misc]
    for nome, valore in campi(c.tutto, cls):
        for a in valore if len(valore) == 1 else ():
            if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato):
                for prova in a[0].prove:
                    stato.prova((Dato(("modulo", cls, numero, nome)),), prova)
    return True


# ------------------------------------------------------------------ JSON Schema
def json_schema(c: Cammino, e: ast.Call, nome: str, stato: Stato) -> None:
    """`jsonschema.validate(dati, SCHEMA)` e' passato senza errori."""
    opzioni = {k.arg: k.value for k in e.keywords}
    if nome in ("jsonschema.validate", "jsonschema.validators.validate"):
        dati = opzioni.get("instance", e.args[0] if e.args else None)
        schema = opzioni.get("schema", e.args[1] if len(e.args) > 1 else None)
        if dati is not None and schema is not None:
            _fatti(c, e, c.val(dati, stato), c.val(schema, stato), stato)
    elif isinstance(e.func, ast.Attribute) and e.func.attr == "validate" and len(e.args) == 1:
        _con_validatore(c, e.func.value, e.args[0], stato)


def _con_validatore(c: Cammino, validatore: ast.expr, dati: ast.expr, stato: Stato) -> bool:
    e = c.tutto.espressione_di(c, validatore)
    if not isinstance(e, ast.Call) or (_dotted(e.func) or "").split(".")[-1] not in _VALIDATORI_JSON or not e.args:
        return False
    _fatti(c, e, c.val(dati, stato), c.val(e.args[0], stato), stato)
    return True


def _fatti(c: Cammino, e: ast.AST, dati: Valore, schema: Valore, stato: Stato) -> None:
    parte = next(iter(dati)) if len(dati) == 1 else None
    s = next(iter(schema)) if len(schema) == 1 else None
    if not isinstance(parte, Oggetto) or parte.tipo != RICHIESTA or not parte.dati or not isinstance(s, Elenco):
        return
    proprieta = dict(s.campi).get("properties", frozenset())
    p = next(iter(proprieta)) if len(proprieta) == 1 else None
    for nome, v in p.campi if isinstance(p, Elenco) else ():
        regole = next(iter(v)) if len(v) == 1 else None
        for prova in _prove_json(c, e, nome, dict(regole.campi)) if isinstance(regole, Elenco) else ():
            for a in c.lib.della_richiesta(str(parte.dati), nome):
                stato.prova(a, prova)


def _prove_json(c: Cammino, e: ast.AST, nome: str, regole: dict[str, Valore]) -> list[Prova]:
    m = c.perche(e, M_("lo schema controlla il campo {nome}", nome=nome))
    out = []
    tipi = [t for a in regole.get("type", ()) for t in (testi(a.elementi) or ["?"] if isinstance(a, Elenco) else [testo_scritto(a) or "?"])]
    if tipi and set(tipi) <= {"integer", "number", "boolean", "null"}:
        out.append(Prova("numero", (m,)))
    if any(_tutto_scritto(regole.get(k, frozenset())) for k in ("enum", "const")):
        out.append(Prova("elenco", (m,)))
    modello = testi(regole.get("pattern", IGNOTO))
    trovata = prova_da_modello(modello[0], True, False, m) if modello and len(modello) == 1 else None
    return [*out, trovata] if trovata is not None else out
