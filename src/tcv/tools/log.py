"""Strumento interno `log`: password, token e chiavi scritti nei log, in Python e JavaScript/TypeScript.

Una riga di log con la password o il token finisce nei file di log, nei servizi che li raccolgono,
nelle segnalazioni di errore e negli screenshot: chi li legge entra al posto dell'utente. Si
guardano solo le chiamate di log (logging, logger, console, winston, pino...) e solo valori
passati cosi' come sono: una variabile o un campo che si chiama come una password, un token,
una chiave o un numero di carta, dentro il messaggio, un f-string, un template o un `+`; e le
intestazioni intere di una richiesta (`request.headers`, `req.cookies`). Un valore passato da
una funzione (`len(password)`, `mask(token)`) non conta. I file di prova si saltano.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.tools.sorgente import argomenti, file_codice, js_senza_commenti, riga, sorgenti
from tcv.lingua import M_, N_, tr

_SENSIBILE = re.compile(r"(?:^|_)(?:password|passwd|pwd|passphrase|secret|api_?key|access_token|refresh_token|"
                        r"auth_token|id_token|api_token|bearer_token|session_token|csrf_token|jwt|private_key|"
                        r"authorization|credit_card|card_number|cvv|cvc|ssn|iban)(?:$|_)")
_INNOCUO = re.compile(r"(?:^|_)(?:len|length|count|type|kind|name|names|file|path|dir|url|uri|id|ids|hash|hashed|"
                      r"env|var|field|fields|label|prompt|hint|policy|reset|required|valid|ok|set|present|exists|"
                      r"enabled|min|max|expires?|expiry|expiration|ttl|age|header|regex|pattern|mask|masked|"
                      r"redacted|placeholder|key_id|kid|version|algo|algorithm|strength|changed|error|errors|msg|"
                      r"message|missing|wrong|invalid|attempts|tries|bytes|prefix|suffix|last4|fingerprint|"
                      r"manager|store|provider|service|helper|form|dialog|input|button|status|state|"
                      r"mode|source|location|scope|scopes|format|config|settings|option|options|flag|rule|rules)"
                      r"(?:$|_)")
_LIVELLI = {"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "trace", "log",
            "verbose", "silly", "notice"}
_RICEVENTE_PY = re.compile(r"(?i)(?:^|\.|_)(?:log|logger|logging|_log|_logger|log_|logs)$")
_RICHIESTA = re.compile(r"^(?:request|req|self\.request|flask\.request|ctx\.request|context\.request)$")
_CHIAMATA_JS = re.compile(r"(?<![\w$])(?:console|(?:[\w$]+\.)*(?:log|logger|_logger|_log|winston|pino|fastify\.log"
                          r"|req\.log|reply\.log))\s*\.\s*(debug|info|warn|warning|error|log|trace|fatal|verbose|"
                          r"silly|notice)\s*\(")
_INTERESSA = re.compile(r"(?i)passw|pwd|secret|token|api_?key|apikey|jwt|private_?key|authorization|credit|card|"
                        r"cvv|ssn|iban|headers|cookies|passphrase")
_CATENA_JS = re.compile(r"^[A-Za-z_$][\w$]*(?:\s*(?:\?\.|\.)\s*[A-Za-z_$][\w$]*|\[\s*['\"][\w-]+['\"]\s*\])*$")


def _snake(nome: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", nome).lower().replace("-", "_")


def sensibile(nome: str | None) -> bool:
    """Il nome di una variabile o di un campo che contiene una password, un token, una chiave o una carta."""
    if not nome:
        return False
    s = _snake(nome.strip("_"))
    return bool(_SENSIBILE.search(s)) and not _INNOCUO.search(s)


def _f(rel: str, r: int, cosa: str, js: bool) -> Finding:
    if cosa == "intestazioni":
        testo = M_("il log scrive tutte le intestazioni o i cookie della richiesta: dentro ci sono Authorization e "
                   "i cookie di sessione, che finiscono nei file di log. Scrivere solo le intestazioni che servono")
    else:
        testo = M_("il log scrive {cosa}: password, token e chiavi finiscono nei file di log, nei servizi che li "
                   "raccolgono e nelle segnalazioni di errore, e chi li legge entra al posto dell'utente. Scrivere "
                   "solo se c'e' ({funzione}) o le ultime quattro cifre", cosa=cosa,
                   funzione="Boolean(...)" if js else "bool(...)")
    return Finding(tool="log", rule_id="log-segreto", message=testo, severity=Severity.LOW,
                   category=Category.SECURITY, path=rel, line=r, cwe=["CWE-532"], fiducia="media")


# --------------------------------------------------------------------------- Python
def _testo_py(n: ast.AST) -> str:
    try:
        return ast.unparse(n)
    except Exception:  # noqa: BLE001 - un nodo strano non deve fermare l'analisi
        return ""


def _nome_py(n: ast.AST) -> str | None:
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return n.attr
    if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant) and isinstance(n.slice.value, str):
        return n.slice.value
    return None


def _valori_argomento(a: ast.AST):
    """I valori di un argomento: pezzi di f-string, destra di %, i due lati di +, argomenti di .format()."""
    if isinstance(a, ast.JoinedStr):
        yield from (v.value for v in a.values if isinstance(v, ast.FormattedValue))
    elif isinstance(a, ast.BinOp) and isinstance(a.op, ast.Mod):
        destra = a.right
        yield from (destra.elts if isinstance(destra, ast.Tuple) else
                    destra.values if isinstance(destra, ast.Dict) else [destra])
    elif isinstance(a, ast.BinOp) and isinstance(a.op, ast.Add):
        yield from (x for x in (a.left, a.right))
    elif isinstance(a, ast.Call) and isinstance(a.func, ast.Attribute) and a.func.attr == "format":
        yield from a.args
        yield from (k.value for k in a.keywords)
    else:
        yield a


def _valori_extra(extra: ast.Dict):
    """I valori di extra={...}: una chiave sensibile con un valore calcolato vale come una variabile con quel nome."""
    for chiave, valore in zip(extra.keys, extra.values, strict=False):
        if isinstance(chiave, ast.Constant) and isinstance(chiave.value, str) and \
                not isinstance(valore, ast.Constant) and sensibile(chiave.value):
            yield ast.Name(id=chiave.value)
        else:
            yield valore


def _valori_py(chiamata: ast.Call):
    """I valori che finiscono nel messaggio: argomenti, pezzi di f-string, % e .format(), extra={...}."""
    for a in [*chiamata.args, *(k.value for k in chiamata.keywords if k.arg != "extra")]:
        yield from _valori_argomento(a)
    for k in chiamata.keywords:
        if k.arg == "extra" and isinstance(k.value, ast.Dict):
            yield from _valori_extra(k.value)


def _chiamata_di_log(n: ast.AST) -> bool:
    return (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in _LIVELLI
            and bool(_RICEVENTE_PY.search(_testo_py(n.func.value))))


def _intestazioni_py(v: ast.AST) -> bool:
    """request.headers / request.cookies, anche dentro dict(...)."""
    if isinstance(v, ast.Attribute) and v.attr in ("headers", "cookies") and _RICHIESTA.match(_testo_py(v.value)):
        return True
    return isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "dict" and bool(v.args) and \
        isinstance(v.args[0], ast.Attribute) and v.args[0].attr in ("headers", "cookies") and \
        bool(_RICHIESTA.match(_testo_py(v.args[0].value)))


def _cosa_scrive_py(chiamata: ast.Call) -> str | None:
    """Il primo valore sensibile che la chiamata scrive nel log ('intestazioni' o il nome), None se nessuno."""
    for v in _valori_py(chiamata):
        if _intestazioni_py(v):
            return "intestazioni"
        nome = _nome_py(v)
        if sensibile(nome):
            return nome or ""
    return None


def analizza_py(rel: str, albero: ast.Module) -> list[Finding]:
    out: list[Finding] = []
    for n in ast.walk(albero):
        if not _chiamata_di_log(n):
            continue
        cosa = _cosa_scrive_py(n)
        if cosa is not None:
            out.append(_f(rel, n.lineno, cosa, False))
    return out


# --------------------------------------------------------------------------- JavaScript
def _pezzi_js(arg: str):
    """I valori di un argomento: pezzi di un + , ${...} dei template, nomi abbreviati in { a, b }."""
    arg = arg.strip()
    if arg.startswith("`"):
        yield from (m.group(1) for m in re.finditer(r"\$\{\s*([^{}]+?)\s*\}", arg))
        return
    if arg.startswith("{"):
        yield from (m.group(1) for m in re.finditer(r"[{,]\s*([A-Za-z_$][\w$]*)\s*(?=[,}])", arg))
        return
    yield from (p.strip() for p in re.split(r"\s\+\s|\+(?=\s*[A-Za-z_$`])", arg))


def analizza_js(rel: str, testo: str) -> list[Finding]:
    codice = js_senza_commenti(testo)
    out: list[Finding] = []
    for m in _CHIAMATA_JS.finditer(codice):
        args, _ = argomenti(codice, m.end() - 1)
        for pezzo in (p for a in args for p in _pezzi_js(a)):
            pezzo = re.sub(r"[!?]$", "", pezzo.strip())
            if not _CATENA_JS.match(pezzo):
                continue
            ultimo = re.split(r"\?\.|\.|\[", pezzo)[-1].strip(" '\"]")
            if ultimo in ("headers", "cookies") and re.match(r"^(?:req|request|ctx\.request|event)\b", pezzo):
                out.append(_f(rel, riga(codice, m.start()), "intestazioni", True))
                break
            if sensibile(ultimo):
                out.append(_f(rel, riga(codice, m.start()), ultimo, True))
                break
    return out


class Log(Tool):
    name = "log"
    description = (N_("Interno: password, token, chiavi e numeri di carta scritti nei log (Python e JavaScript), "
                   "intestazioni intere delle richieste nei log"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return bool(file_codice(ctx)), tr("nessun file Python o JavaScript/TypeScript")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        n = 0
        file = [f for f in ctx.scan_files if not ctx.is_test_path(f) and not ctx.is_example_path(f)]
        for rel, testo, albero in sorgenti(ctx.root, file, _INTERESSA, _INTERESSA,
                                           lambda rel, riga: ctx.segna_sintassi(self.name, rel, riga)):
            n += 1
            out += analizza_py(rel, albero) if albero is not None else analizza_js(rel, testo)
        return out, tr("{n} file guardati", n=n)
