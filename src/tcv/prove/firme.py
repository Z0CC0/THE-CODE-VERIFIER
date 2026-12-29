"""Dati firmati e modelli di pagina, in Python.

Un dato con la firma controllata (`hmac.compare_digest`, `Signer.unsign`) lo ha scritto il programma: chi sta fuori non
ha la chiave. Vale per gli oggetti ricostruiti (pickle), non per un comando o una pagina. Una chiave scritta nel codice
non conta: la conosce chiunque lo legga."""

from __future__ import annotations

import ast
import re
from typing import TYPE_CHECKING

from tcv.lingua import M_
from tcv.prove.dominio import (
    DAL_MODELLO,
    Dato,
    Elenco,
    Oggetto,
    Prova,
    Stato,
    Valore,
    conserva,
    dato,
    motivi_sicuri,
    testo_scritto,
)

if TYPE_CHECKING:
    from tcv.prove.cammino import Cammino

CONFRONTI = {"hmac.compare_digest", "secrets.compare_digest", "django.utils.crypto.constant_time_compare"}
_FIRMATARI = {"itsdangerous.Signer", "itsdangerous.TimestampSigner"}
_DI_DJANGO = {"django.core.signing.Signer", "django.core.signing.TimestampSigner"}   # la chiave e' SECRET_KEY
_LA_FIRMA_STESSA = {"hexdigest", "digest", "encode", "decode", "hex", "copy"}
_DECODIFICANO = {"base64.b64decode", "base64.urlsafe_b64decode", "base64.standard_b64decode", "base64.b32decode", "base64.a85decode",
                 "base64.b85decode", "binascii.unhexlify", "binascii.a2b_base64", "bytes.fromhex", "zlib.decompress", "gzip.decompress"}
AMBIENTI = {"jinja2.Environment", "jinja2.sandbox.SandboxedEnvironment"}


def chiama(c: Cammino, e: ast.Call, nome: str, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    if nome in ("hmac.new", "hmac.digest") and args:
        dati = args[1] if len(args) > 1 else kw.get("msg")
        return frozenset({Oggetto("firma", dati)}) if dati and _chiave_segreta(c, args[0]) else None
    if nome in _FIRMATARI:
        chiave = args[0] if args else kw.get("secret_key")
        return frozenset({Oggetto("firmatario")}) if chiave and _chiave_segreta(c, chiave) else None
    if nome in _DI_DJANGO and not args and not kw:
        return frozenset({Oggetto("firmatario")})
    if nome in _DECODIFICANO and args and all(isinstance(a, tuple) and any(isinstance(p, Dato) and _firmato(p) for p in a) for a in args[0]):
        return conserva(args[0], ("firmato",))
    return _modelli(c, e, nome, args, kw, stato) or _metodi(c, e, args, kw, stato)


def _firmato(d: Dato) -> bool:
    return any(p.come == "firmato" for p in d.prove)


def _chiave_segreta(c: Cammino, v: Valore) -> bool:
    return bool(v) and c.affidabile(v) and all(testo_scritto(a) is None for a in v)


def _metodi(c: Cammino, e: ast.Call, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    if not isinstance(e.func, ast.Attribute):
        return None
    base = c.val(e.func.value, stato)
    o = next(iter(base)) if len(base) == 1 else None
    if not isinstance(o, Oggetto):
        return None
    if o.tipo == "firma" and e.func.attr in _LA_FIRMA_STESSA:
        return base
    if o.tipo == "firmatario" and e.func.attr == "unsign" and args:
        m = c.perche(e, M_("la firma del dato e' controllata con {funzione}: puo' averlo scritto solo il programma", funzione="unsign"))
        return dato(None, Prova("firmato", (m,)))
    if o.tipo == "ambiente" and e.func.attr == "from_string" and args:
        return frozenset({Oggetto("modello", args[0])})
    if o.tipo == "ambiente" and e.func.attr in ("get_template", "select_template"):
        return frozenset({Oggetto("modello")})   # il testo sta in un file: qui si sa solo che protegge
    if o.tipo in ("modello", "modello-django") and e.func.attr == "render":
        passati = [*args, *kw.values()]
        if o.tipo == "modello-django" and not (passati and all(isinstance(a, Elenco) for a in passati[0])):
            return None   # un Context che qui non si vede puo' avere la protezione spenta
        return _pagina(c, e, o, passati)
    return None


def controllata(c: Cammino, e: ast.Call, nome: str, stato: Stato) -> None:
    """`hmac.compare_digest(attesa, firma)` ha detto di si': i dati di quella firma li ha scritti il programma."""
    if len(e.args) != 2:
        return
    firme = [o for a in e.args for v in [c.val(a, stato)] if len(v) == 1 and isinstance(o := next(iter(v)), Oggetto) and o.tipo == "firma"]
    if len(firme) != 1 or not isinstance(firme[0].dati, frozenset) or len(firme[0].dati) != 1:
        return
    m = c.perche(e, M_("la firma del dato e' controllata con {funzione}: puo' averlo scritto solo il programma", funzione=nome))
    stato.prova(next(iter(firme[0].dati)), Prova("firmato", (m,)))


# ------------------------------------------------------------------ modelli di pagina scritti nel codice
def _modelli(c: Cammino, e: ast.Call, nome: str, args: list[Valore], kw: dict, stato: Stato) -> Valore | None:
    if nome == "django.template.Template" and args:
        return frozenset({Oggetto("modello-django", args[0])})
    if nome in ("django.template.Context", "django.template.RequestContext"):
        dati = args[1:] if nome.endswith("RequestContext") else args
        return dati[0] if len(dati) == 1 and not kw else frozenset({Oggetto("pronto")})   # autoescape=False
    if nome in AMBIENTI or nome == "jinja2.Template":
        protegge = next((k.value for k in e.keywords if k.arg == "autoescape"), None)
        if protegge is None or not _acceso(c, protegge, stato) or _si_spegne(c):
            return None
        return frozenset({Oggetto("modello", args[0]) if nome == "jinja2.Template" and args else Oggetto("ambiente")})
    return None


def _acceso(c: Cammino, e: ast.expr, stato: Stato) -> bool:
    """`autoescape=True`, o `select_autoescape()` che vale anche per i modelli scritti nel codice."""
    if isinstance(e, ast.Constant):
        return e.value is True
    if not isinstance(e, ast.Call) or c.nome_pieno(e.func, stato) != "jinja2.select_autoescape" or len(e.args) > 2:
        return False
    return all(k.arg != "default_for_string" or (isinstance(k.value, ast.Constant) and k.value.value is True) for k in e.keywords)


def _si_spegne(c: Cammino) -> bool:
    """`ambiente.autoescape = False` da qualche parte."""
    return any(re.search(r"\.autoescape\s*=(?!=)|\.overlay\(", c.tutto.sorgenti.get(rel, "")) for rel in c.tutto.vicini(c.modulo))


def _pagina(c: Cammino, e: ast.Call, o: Oggetto, passati: list[Valore]) -> Valore:
    """La pagina che esce da un modello scritto nel codice, con ogni dato protetto."""
    if not isinstance(o.dati, frozenset) or motivi_sicuri("modello", o.dati) is None or any(_pronto(v) for v in passati):
        return c.nuovo()
    return dato(None, Prova("html-pulito", (c.perche(e, DAL_MODELLO),)))


def _pronto(v: Valore) -> bool:
    """Dentro c'e' un Markup(...) o un mark_safe(...): il modello non lo protegge."""
    return any((isinstance(a, Oggetto) and a.tipo == "pronto") or (isinstance(a, Elenco) and (
        _pronto(a.elementi) or any(_pronto(x) for _, x in a.campi))) for a in v)
