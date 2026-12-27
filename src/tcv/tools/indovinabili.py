"""Due regole dello strumento `crittografia` sui segreti che si indovinano (Python e JavaScript/TypeScript).

- `cripto-segreto-riserva`: la chiave che firma i token, la password dell'amministratore o quella del database si legge
  dall'ambiente, ma se la variabile manca si usa un valore scritto nel codice (`process.env.JWT_SECRET || "dev"`,
  `os.environ.get("SECRET_KEY", "dev")`). Non conta se la riserva e' vuota, se senza la variabile il programma si ferma,
  se succede solo in sviluppo, o se la chiave serve a parlare con un servizio di altri (la' una chiave finta non apre
  niente);
- `cripto-codice-prevedibile`: codici di recupero e di invito, OTP, token e sessioni fatti con l'orario, con un contatore
  o con numeri casuali prevedibili. Quando il nome dice da solo che e' un segreto e c'e' di mezzo `random`, lo segnala
  gia' `cripto-random-segreto`.
"""

from __future__ import annotations

import ast
import re

from tcv.lingua import M_
from tcv.models import Category, Finding, Severity
from tcv.tools.sorgente import (SVILUPPO, CodiceJs, costanti_js, parole, py_assegnazioni, py_completo, py_fisso, py_kw, py_nome,
                                riga, tutti_i_nodi)

# le parole in piu' da cercare in un file, oltre a quelle di `crittografia` (token, secret, random...)
INTERESSA = re.compile(r"(?i)process\.env|environ|getenv|BaseSettings|\botp|invit|reset|recover")
_AMBIENTE_PY = re.compile(r"environ|getenv|BaseSettings|\bconfig\(|\benv[.(]")
_FONTI_PY = re.compile(r"\btime\b|datetime|uuid1|\brandom\b|\bnext\(|(?i:counter|contatore|seq|count|progressivo)")


def _f(rel: str, regola: str, msg: str, sev: Severity, riga_: int, cwe: list[str]) -> Finding:
    return Finding(tool="crittografia", rule_id=f"cripto-{regola}", message=msg, severity=sev, category=Category.SECURITY,
                   path=rel, line=riga_, cwe=cwe)


# ================================================================= segreto con un valore di riserva
# l'ultima parola dice che la variabile non e' il segreto ma qualcosa che lo riguarda (JWT_SECRET_NAME, TOKEN_TTL)
_RIGUARDA = {"name", "path", "file", "url", "uri", "id", "ids", "expiry", "expires", "expiration", "exp", "ttl", "age", "alg",
             "algorithm", "algo", "issuer", "audience", "length", "len", "size", "header", "prefix", "suffix", "type", "format",
             "host", "port", "region", "version", "rounds", "count", "limit", "days", "hours", "minutes", "seconds", "dir",
             "timeout", "enabled", "mode", "provider", "manager", "arn", "store", "backend", "field", "param", "domain", "scope",
             "scopes", "env", "var", "policy", "regex", "pattern", "label", "hint", "nome", "percorso", "durata", "scadenza"}
# la chiave di un servizio di altri: se manca, quella finta non apre niente a nessuno
_DI_ALTRI = {"client", "consumer", "aws", "azure", "gcp", "google", "github", "gitlab", "openai", "anthropic", "claude", "gemini",
             "stripe", "paypal", "twilio", "slack", "discord", "telegram", "sendgrid", "mailgun", "smtp", "mail", "email", "s3",
             "minio", "bucket", "npm", "pypi", "hf", "huggingface", "bot", "oauth", "sentry", "proxy", "captcha", "recaptcha",
             "facebook", "twitter", "spotify", "apple", "cloudflare", "vercel", "supabase", "firebase", "algolia", "mapbox",
             "test", "tests", "fake", "mock", "example"}
_SEGRETO = {"secret", "secrets", "segreto", "pepper"}
# come finisce il nome di un segreto: JWT_SECRET, SECRET_KEY_BASE; in SECRETS_TEAM o SECRET_BACKUP e' un'altra cosa
_IN_FONDO = _SEGRETO | {"key", "keys", "chiave", "base", "token", "salt", "value", "string", "current", "primary"}
_CHIAVI_NOSTRE = {"jwt", "session", "cookie", "sign", "signing", "signature", "encrypt", "encryption", "crypto", "cipher", "hmac",
                  "master", "csrf", "private", "aes", "fernet"}
_PASSWORD = {"password", "passwd", "pwd", "pass", "passphrase"}
_BASE_DATI = {"db", "database", "postgres", "postgresql", "pg", "mysql", "mariadb", "mongo", "mongodb", "redis", "sql", "mssql"}
_PUBBLICHE = re.compile(r"^(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_")
_VALORE_NO = re.compile(r"(?i)^(?:|true|false|none|null|undefined|\d{1,4}|(?:https?:|\.{0,2}/|~/).*)$", re.DOTALL)
_FILE_PROVA = re.compile(r"(?i)(?:^|[/_.\-])(?:dev|development|local|example|sample|tests?|testing|mocks?|fixtures?|sviluppo"
                         r"|esempio)(?:[/_.\-]|$)")
_FIRMA, _ENTRA, _DATI = "firma", "entra", "dati"


def _a_cosa_serve(nome: str) -> str | None:
    """Che cosa apre il segreto con questo nome: `firma` (token, sessioni, cifratura), `entra` (una password o un token
    che fa entrare nel programma), `dati` (la password del database). None se non e' un segreto di questo programma."""
    p = parole(nome)
    tutte = set(p)
    if not p or p[-1] in _RIGUARDA or _PUBBLICHE.match(nome) or tutte & _DI_ALTRI:
        return None
    if (tutte & _SEGRETO and p[-1] in _IN_FONDO) or (p[-1] in ("key", "keys", "chiave") and tutte & _CHIAVI_NOSTRE):
        return _FIRMA
    if tutte & _PASSWORD:
        if tutte & _BASE_DATI:
            return _DATI
        return _ENTRA if tutte & {"admin", "root", "superuser", "master", "dashboard", "login"} else None
    return _ENTRA if p[-1] == "token" and tutte & {"admin", "auth", "internal", "service", "master", "bearer"} else None


def _riserva(rel: str, riga_: int, nome: str, serve: str) -> Finding:
    if serve == _DATI:
        msg = M_("se manca la variabile {nome} il database si apre con la password scritta nel codice: chi legge il codice e "
                 "raggiunge il database entra. Fermare l'avvio con un errore quando la variabile manca", nome=nome)
    elif serve == _ENTRA:
        msg = M_("se manca la variabile {nome} si entra con il valore scritto nel codice, che chiunque legga il codice conosce, "
                 "e nessuno se ne accorge perche' il programma parte lo stesso. Fermare l'avvio con un errore quando la "
                 "variabile manca", nome=nome)
    else:
        msg = M_("se manca la variabile {nome} si firma e si cifra con il valore scritto nel codice: chi lo legge (o prova i "
                 "valori piu' comuni) si fabbrica una sessione o un token di chiunque, e nessuno se ne accorge perche' il "
                 "programma parte lo stesso. Fermare l'avvio con un errore quando la variabile manca", nome=nome)
    return _f(rel, "segreto-riserva", msg, Severity.LOW if serve == _DATI else Severity.MEDIUM, riga_, ["CWE-798", "CWE-1188"])


_LETTORI = {"os.environ.get", "os.getenv", "environ.get", "getenv"}


def _variabile_py(n: ast.AST, alias: dict[str, str]) -> tuple[str, ast.expr | None] | None:
    """(variabile, valore di riserva) di una lettura dall'ambiente: os.environ.get, os.getenv, e config(...) o env(...)
    delle librerie di configurazione, con `default=`."""
    if not isinstance(n, ast.Call) or not n.args or not isinstance(n.args[0], ast.Constant) \
            or not isinstance(n.args[0].value, str):
        return None
    nome = py_completo(n.func, alias) or ""
    if nome in _LETTORI:
        return n.args[0].value, n.args[1] if len(n.args) > 1 else py_kw(n, "default")
    if re.search(r"(?:^|\.)(?:config|env|env\.str)$", nome) and re.fullmatch(r"[A-Z][A-Z0-9_]+", n.args[0].value):
        return n.args[0].value, py_kw(n, "default")
    return None


def _letture_py(albero: ast.Module, alias: dict[str, str]):
    """(nodo, variabile, valore di riserva) di ogni segreto letto dall'ambiente con una riserva."""
    for n in tutti_i_nodi(albero):
        letta = _variabile_py(n, alias)
        if letta and letta[1] is not None:
            yield n, letta[0], letta[1]
        elif isinstance(n, ast.BoolOp) and isinstance(n.op, ast.Or):  # os.environ.get("X") or "dev"
            prima = _variabile_py(n.values[0], alias)
            if prima:
                yield n, prima[0], n.values[-1]
        elif isinstance(n, ast.ClassDef) and any((py_nome(b) or "").endswith("BaseSettings") for b in n.bases):
            yield from _campi_impostazioni(n)


def _campi_impostazioni(classe: ast.ClassDef):
    """I campi di una classe di pydantic-settings: si leggono dall'ambiente, e il valore scritto e' la riserva."""
    for st in classe.body:
        if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
            v = st.value
            if isinstance(v, ast.Call) and (py_nome(v.func) or "") in ("Field", "SecretStr"):
                v = v.args[0] if v.args else py_kw(v, "default") or v
            yield st, st.target.id, v


def _riceventi_py(albero: ast.Module) -> dict[int, str]:
    """id del valore -> chi lo riceve: la variabile o la proprieta' assegnata, l'argomento con nome."""
    out: dict[int, str] = {}
    for n in tutti_i_nodi(albero):
        if isinstance(n, ast.Assign):
            nome = py_nome(n.targets[0]) or _chiave(n.targets[0])
            if nome:
                out[id(n.value)] = nome.split(".")[-1]
        elif isinstance(n, ast.keyword) and n.arg:
            out[id(n.value)] = n.arg
        elif isinstance(n, ast.Dict):
            out |= {id(v): k.value for k, v in zip(n.keys, n.values, strict=True)
                    if isinstance(k, ast.Constant) and isinstance(k.value, str)}
    return out


def _chiave(b: ast.AST) -> str | None:
    """d["token"] -> token"""
    if isinstance(b, ast.Subscript) and isinstance(b.slice, ast.Constant) and isinstance(b.slice.value, str):
        return b.slice.value
    return None


def _si_ferma(corpo: list[ast.stmt]) -> bool:
    return any(isinstance(x, ast.Raise) or (isinstance(x, ast.Call) and (py_nome(x.func) or "") in (
        "sys.exit", "exit", "quit", "os._exit", "abort")) for st in corpo for x in ast.walk(st))


def _parla_di(n: ast.AST, nomi: set[str]) -> bool:
    return any((isinstance(x, ast.Constant) and x.value in nomi) or (isinstance(x, ast.Name) and x.id in nomi)
               or (isinstance(x, ast.Attribute) and x.attr in nomi) for x in ast.walk(n))


def _controllata_py(albero: ast.Module, nomi: set[str]) -> bool:
    """Il file si ferma (raise, sys.exit, assert) guardando la variabile, chi la riceve o il valore di riserva."""
    for n in tutti_i_nodi(albero):
        if (isinstance(n, ast.If) and _si_ferma(n.body) and _parla_di(n.test, nomi)) or \
                (isinstance(n, ast.Assert) and _parla_di(n.test, nomi)):
            return True
    return False


def _solo_sviluppo_py(albero: ast.Module) -> set[int]:
    """Gli id dei nodi dentro un `if` (o un `a if c else b`) che parla di sviluppo o di produzione."""
    out: set[int] = set()
    for n in tutti_i_nodi(albero):
        if isinstance(n, (ast.If, ast.IfExp)) and SVILUPPO.search(ast.unparse(n.test)):
            out |= {id(x) for x in ast.walk(n)}
    return out


def _riserve_py(rel: str, albero: ast.Module, alias: dict[str, str]) -> list[Finding]:
    out: list[Finding] = []
    letture = [] if _FILE_PROVA.search(rel) else list(_letture_py(albero, alias))
    if not letture:
        return out
    assegnati, riceventi, sviluppo = py_assegnazioni(albero), _riceventi_py(albero), _solo_sviluppo_py(albero)
    visti: set[int] = set()
    for n, variabile, riserva in letture:
        valore = py_fisso(riserva, assegnati)
        testo = valore.decode("utf-8", "replace") if isinstance(valore, bytes) else valore
        ricevente = riceventi.get(id(n), "")
        serve = _a_cosa_serve(variabile) or (_a_cosa_serve(ricevente) if not set(parole(variabile)) & (_DI_ALTRI | _RIGUARDA)
                                             else None)
        riga_ = getattr(n, "lineno", 1)
        if testo is None or _VALORE_NO.match(testo) or serve is None or id(n) in sviluppo or riga_ in visti:
            continue
        if not _controllata_py(albero, {x for x in (variabile, ricevente, testo) if x}):
            visti.add(riga_)
            out.append(_riserva(rel, riga_, variabile, serve))
    return out


_AMBIENTE_JS = (r"(?:(?:\bprocess\s*\.\s*env|\bBun\s*\.\s*env|(?<![\w$.])env)\s*(?:\.\s*(?P<a>[A-Za-z_]\w*)|\[\s*['\"](?P<b>\w+)['\"]\s*\])"
                r"|\bDeno\s*\.\s*env\s*\.\s*get\(\s*['\"](?P<c>\w+)['\"]\s*\))")
_TESTO_JS = r"(?P<q>['\"`])(?P<v>(?:\\.|(?!(?P=q))[^\\\n])*)(?P=q)"
_RISERVA_JS = re.compile(_AMBIENTE_JS + r"\s*!?\s*\)?\s*(?:\|\||\?\?)\s*(?:" + _TESTO_JS + r"|(?P<n>[A-Za-z_$][\w$]*)(?![\w$.(\[]))")
_SCOMPOSTO_JS = re.compile(r"\{([^{}]*)\}\s*=\s*(?:process|Bun)\s*\.\s*env\b")
_CAMPO_JS = re.compile(r"\b(?P<a>[A-Za-z_]\w*)\s*(?::\s*[\w$]+\s*)?=\s*" + _TESTO_JS)
_SCHEMA_JS = re.compile(r"\b(?P<a>[A-Z][A-Z0-9_]+)['\"]?\s*:\s*z\s*\.\s*string\(\)[^,\n]*?\.default\(\s*" + _TESTO_JS)
_CHI_RICEVE_JS = re.compile(r"([A-Za-z_$][\w$]*)['\"]?\s*(?::\s*string\s*)?[:=]\s*\(?\s*$")
_USO_JS = re.compile(r"\b(?:jwt\s*\.\s*(?:sign|verify)|createHmac|create(?:De|C)ipheriv)\s*\([^;\n]*$")


def _letture_js(codice: str):
    """(posizione, variabile, valore di riserva) delle letture dall'ambiente con una riserva scritta nel codice."""
    costanti = costanti_js(codice)
    for m in _RISERVA_JS.finditer(codice):
        valore = m.group("v") if m.group("q") else costanti.get(m.group("n") or "")
        if valore is not None:
            yield m.start(), next(g for g in m.group("a", "b", "c") if g), valore
    for m in _SCOMPOSTO_JS.finditer(codice):
        for c in _CAMPO_JS.finditer(codice, m.start(1), m.end(1)):
            yield c.start(), c.group("a"), c.group("v")
    if "process.env" in codice:
        for m in _SCHEMA_JS.finditer(codice):
            yield m.start(), m.group("a"), m.group("v")


def _controllata_js(codice: str, nomi: set[str], valore: str) -> bool:
    """Un `if` che nomina la variabile, chi la riceve o il valore di riserva e poi si ferma (throw, process.exit)."""
    cercati = "|".join([rf"(?<![\w$]){re.escape(n)}(?![\w$])" for n in sorted(nomi)] + [rf"['\"`]{re.escape(valore)}['\"`]"])
    return any(re.search(cercati, m.group(1)) for m in re.finditer(
        r"\bif\s*\(([^{};]{1,400}?)\)\s*(?:\{[^{}]{0,600}?)?\b(?:throw|process\s*\.\s*exit|Deno\s*\.\s*exit)\b", codice))


def _uso_js(variabile: str, ricevente: str, prima: str) -> str | None:
    """A che cosa serve la variabile: lo dice il suo nome o, se il nome e' generico, chi la riceve."""
    serve = _a_cosa_serve(variabile)
    if serve is None and not set(parole(variabile)) & (_DI_ALTRI | _RIGUARDA):
        serve = _FIRMA if _USO_JS.search(prima) else _a_cosa_serve(ricevente)
    return serve


def _riserve_js(rel: str, codice: str, js: list[CodiceJs]) -> list[Finding]:
    out: list[Finding] = []
    visti: set[int] = set()
    for pos, variabile, valore in _letture_js(codice) if not _FILE_PROVA.search(rel) else ():
        prima = codice[max(0, pos - 160):pos]
        riceve = _CHI_RICEVE_JS.search(prima)
        ricevente = riceve.group(1) if riceve else ""
        serve = _uso_js(variabile, ricevente, prima)
        riga_ = riga(codice, pos)
        if serve is None or _VALORE_NO.match(valore) or "${" in valore or riga_ in visti:
            continue
        if not js:
            js.append(CodiceJs(codice))
        if not js[0].solo_sviluppo(pos) and not _controllata_js(codice, {x for x in (variabile, ricevente) if x}, valore):
            visti.add(riga_)
            out.append(_riserva(rel, riga_, variabile, serve))
    return out


# ================================================================= codice prevedibile
_SEGRETI = {"token", "otp", "secret", "segreto", "password", "passwd", "pwd"}
_CODICI = {"code", "codice", "pin", "voucher", "link", "key"}
# a che cosa serve il codice: con una di queste parole nel nome non serve altro
_SCOPO = {"reset", "invite", "invitation", "invito", "recovery", "recover", "recupero", "verification", "verify", "verifica", "otp",
          "auth", "login", "access", "accesso", "api", "csrf", "magic", "activation", "attivazione", "confirm", "confirmation",
          "conferma", "signup", "session", "sessione", "admin"}
_NEUTRE = {"new", "the", "random", "generated", "user", "my", "nuovo", "nuova", "gen", "generate", "make", "create", "get",
           "genera", "crea", "temp", "tmp", "raw", "short", "unique"}
_CONTESTO = re.compile(r"(?i)reset|forgot|recover|recupera|invit|\botp\b|2fa|mfa|verif(?:y|ica|ication)|one.?time|sign_?up"
                       r"|send_?(?:e?mail|sms|otp|code)|magic|activation|csrf|set_?cookie")
_CONTATORE = {"counter", "contatore", "count", "seq", "sequence", "sequenza", "progressivo"}
_FORSE_FORTE = {"rand", "random", "salt", "secret", "nonce", "uuid", "key", "token", "entropy", "hash", "digest", "signature"}
_ORARIO, _CASO, _CONTA, _NEUTRO = "orario", "caso", "conta", "neutro"


def _tipo_codice(nome: str) -> str | None:
    """`certo` se il nome dice da solo che e' un codice da non indovinare (reset_token, inviteCode), `forse` se serve
    guardare intorno (token, code), None se e' altro (status_code, cancel_token, token_expires)."""
    p = [x for x in parole(nome) if x not in ("str", "value", "string", "valore")]
    if p[-2:] == ["session", "id"] or p in (["sid"], ["sessid"]):
        return "sessione"
    if not p or p[-1] not in _SEGRETI | _CODICI:
        return None
    altre = set(p[:-1])
    if p[-1] == "key":
        altre.discard("magic")  # STYLE_MAGIC_KEY e' un segnaposto, un magic link no
    if altre & _SCOPO and not altre & {"cache", "error", "status", "exit"}:
        return "certo"
    return "forse" if p[-1] != "key" and altre <= _NEUTRE | _SEGRETI else None


def _prevedibile(rel: str, riga_: int, nome: str, fonte: str) -> Finding:
    if fonte == _ORARIO:
        msg = M_("{nome} si ricava dall'orario: chi sa piu' o meno quando e' stato creato prova i pochi valori possibili e lo "
                 "trova. Usare un valore casuale fatto apposta: secrets.token_urlsafe in Python, crypto.randomBytes o "
                 "crypto.randomUUID in JavaScript", nome=nome)
    elif fonte == _CONTA:
        msg = M_("{nome} si ricava da un contatore: chi ne riceve uno conosce anche quelli degli altri, uno prima e uno dopo. "
                 "Usare un valore casuale fatto apposta: secrets.token_urlsafe in Python, crypto.randomBytes o "
                 "crypto.randomUUID in JavaScript", nome=nome)
    else:
        msg = M_("{nome} e' fatto con numeri casuali che si possono prevedere da quelli gia' visti, e qui serve a dimostrare chi "
                 "si e'. Usare secrets in Python, crypto.randomInt o crypto.getRandomValues in JavaScript", nome=nome)
    return _f(rel, "codice-prevedibile", msg, Severity.MEDIUM, riga_, ["CWE-330", "CWE-340"])


_OROLOGI = {"time.time", "time.time_ns", "time.monotonic", "time.perf_counter", "datetime.now", "datetime.utcnow", "datetime.today",
            "datetime.datetime.now", "datetime.datetime.utcnow", "datetime.datetime.today", "uuid.uuid1"}
_CASUALI = {"random.random", "random.randint", "random.randrange", "random.choice", "random.choices", "random.sample",
            "random.getrandbits", "random.uniform", "random.randbytes"}
_TRASPARENTI = {"str", "int", "hex", "oct", "format", "round", "abs", "repr", "bytes", "hash", "list", "float"}
_METODI = {"hexdigest", "digest", "encode", "decode", "upper", "lower", "strip", "replace", "zfill", "rjust", "ljust", "format",
           "strftime", "timestamp", "isoformat", "join", "hex"}


def _chiamata(n: ast.expr, alias: dict[str, str]) -> str:
    """Il nome completo di una funzione, anche in `__import__("time").time`."""
    if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Call) and py_nome(n.value.func) == "__import__" \
            and n.value.args and isinstance(n.value.args[0], ast.Constant):
        return f"{n.value.args[0].value!s}.{n.attr}"
    return py_completo(n, alias) or ""


def _pezzi(n: ast.AST) -> list[ast.AST]:
    """I pezzi di cui e' fatto un testo: gli addendi di una somma, cio' che sta nelle graffe di una f-string..."""
    if isinstance(n, ast.BinOp):
        return [n.left, n.right]
    if isinstance(n, ast.JoinedStr):
        return list(n.values)
    if isinstance(n, (ast.FormattedValue, ast.Subscript)):
        return [n.value]
    if isinstance(n, ast.UnaryOp):
        return [n.operand]
    if isinstance(n, (ast.GeneratorExp, ast.ListComp)):
        return [n.elt]
    return list(n.elts) if isinstance(n, (ast.Tuple, ast.List)) else []


def _nome_neutro(nome: str) -> str | None:
    p = set(parole(nome.split(".")[-1]))
    return _CONTA if p & _CONTATORE else None if p & _FORSE_FORTE else _NEUTRO


def _da_chiamata(n: ast.Call, alias: dict[str, str]) -> str | list[ast.AST] | None:
    """La fonte di una chiamata, se si conosce; altrimenti i pezzi da guardare; None se non si sa che cosa fa."""
    nome = _chiamata(n.func, alias)
    if nome in _OROLOGI or nome in _CASUALI:
        return _ORARIO if nome in _OROLOGI else _CASO
    if nome == "next" and n.args:
        return _CONTA if _nome_neutro(py_nome(n.args[0]) or "") == _CONTA else None
    if nome in _TRASPARENTI or nome.startswith(("hashlib.", "base64.")):
        return [*n.args]
    if isinstance(n.func, ast.Attribute) and n.func.attr in _METODI:
        return [n.func.value, *n.args]
    return None


def _un_passo(n: ast.AST, alias: dict[str, str], locali: dict[str, ast.expr]) -> str | list[ast.AST] | None:
    if isinstance(n, ast.Constant):
        return _NEUTRO
    if isinstance(n, ast.Name):
        return [locali[n.id]] if n.id in locali else _nome_neutro(n.id)
    if isinstance(n, ast.Attribute):  # datetime.now().microsecond
        return [n.value] if isinstance(n.value, ast.Call) else _nome_neutro(n.attr)
    return _da_chiamata(n, alias) if isinstance(n, ast.Call) else _pezzi(n)


def _da_dove(n: ast.AST, alias: dict[str, str], locali: dict[str, ast.expr], passi: int = 12) -> str | None:
    """Da dove viene il valore: orario, contatore, numeri casuali prevedibili, o `neutro` (testi e dati qualsiasi).
    None appena c'e' un pezzo che non si conosce: potrebbe essere quello che lo rende segreto."""
    figli = _un_passo(n, alias, locali) if passi >= 0 else None
    if not isinstance(figli, list):
        return figli
    fonti = [_da_dove(f, alias, locali, passi - 1) for f in figli]
    if not fonti or None in fonti:
        return None
    return next((x for x in fonti if x != _NEUTRO), _NEUTRO)


def _bersagli(st: ast.AST, funzione: str):
    """(nome, valore) di cio' che un nodo assegna: variabili, chiavi di un dizionario, argomenti con nome, il return di
    una funzione che si chiama come un codice."""
    if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
        for b in st.targets if isinstance(st, ast.Assign) else [st.target]:
            nome = py_nome(b) or _chiave(b)
            if nome:
                yield nome.split(".")[-1], st.value
    elif isinstance(st, ast.Return) and st.value is not None:
        yield funzione, st.value
    elif isinstance(st, ast.keyword) and st.arg:
        yield st.arg, st.value
    elif isinstance(st, ast.Dict):
        yield from ((k.value, v) for k, v in zip(st.keys, st.values, strict=True)
                    if isinstance(k, ast.Constant) and isinstance(k.value, str))


def _funzioni_con_fonti(testo: str, albero: ast.Module) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Le funzioni che nominano l'orologio, un contatore o il modulo random."""
    if not _FONTI_PY.search(testo):
        return []
    righe = testo.split("\n")
    return [fn for fn in tutti_i_nodi(albero) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))
            and _FONTI_PY.search("\n".join(righe[fn.lineno - 1:fn.end_lineno]))]


def _assegnate_una_volta(fn: ast.AST) -> dict[str, ast.expr]:
    valori: dict[str, list[ast.expr]] = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name):
            valori.setdefault(n.targets[0].id, []).append(n.value)
    return {k: v[0] for k, v in valori.items() if len(v) == 1}


def _codici_py(rel: str, testo: str, albero: ast.Module, alias: dict[str, str]) -> list[Finding]:
    trovati: dict[int, Finding] = {}
    for fn in _funzioni_con_fonti(testo, albero):
        locali = _assegnate_una_volta(fn)
        contesto = ""
        for nome, valore in (b for n in ast.walk(fn) for b in _bersagli(n, fn.name)):
            tipo = _tipo_codice(nome)
            if tipo is None or valore.lineno in trovati or py_nome(valore) is not None:
                continue
            fonte = _da_dove(valore, alias, locali)
            if fonte in (None, _NEUTRO) or (fonte == _CONTA and tipo != "certo"):
                continue
            contesto = contesto or ast.unparse(fn)
            if _vale(tipo, contesto):
                trovati[valore.lineno] = _prevedibile(rel, valore.lineno, nome, fonte or "")
    return list(trovati.values())


def _vale(tipo: str, contesto: str) -> bool:
    if tipo == "sessione":  # l'id di sessione conta solo se e' quello del cookie, non un'etichetta nei registri
        return bool(re.search(r"(?i)set_?-?cookie|\.cookies?\b", contesto))
    return tipo == "certo" or bool(_CONTESTO.search(contesto))


_FONTE_JS = re.compile(r"\bDate\s*\.\s*now\s*\(|\bnew\s+Date\s*\(\s*\)|\bperformance\s*\.\s*now\s*\(|\bMath\s*\.\s*random\s*\("
                       r"|(?:\+\+|\b)[\w$.]*(?:[cC]ounter|[cC]ontatore|Seq|seq|[sS]equence)\b(?:\+\+)?")
_RICEVE_JS = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[\w.<>\[\]| ]+)?=(?![=>])\s*"
                        r"|([A-Za-z_$][\w$]*)\s*=(?![=>])\s*|([A-Za-z_$][\w$]*)['\"]?\s*:(?!:)\s*|\breturn\s+")
_CHIAMATE_JS = re.compile(r"([A-Za-z_$][\w$]*)\s*\(")
_TRASPARENTI_JS = {"String", "Number", "floor", "round", "ceil", "abs", "toString", "substring", "substr", "slice", "now", "Date",
                   "getTime", "random", "padStart", "padEnd", "createHash", "update", "digest", "parseInt", "from", "btoa", "replace",
                   "toUpperCase", "toLowerCase", "join", "concat", "charAt", "toFixed", "toISOString", "valueOf", "md5", "sha1",
                   "sha256"}


def _fonte_js(espressione: str) -> str | None:
    """Come _da_dove: la fonte se tutte le chiamate dell'espressione sono trasformazioni di un testo."""
    if any(c not in _TRASPARENTI_JS for c in _CHIAMATE_JS.findall(espressione)) or re.search(
            r"(?i)secret|salt|nonce|uuid|rand(?!om\s*\()|=>|\?|token|key", espressione):
        return None
    trovate = [m.group() for m in _FONTE_JS.finditer(espressione)]
    if not trovate:
        return None
    if any("random" in t for t in trovate):
        return _CASO
    return _ORARIO if any(re.search(r"Date|performance", t) for t in trovate) else _CONTA


def _chi_riceve_js(js: CodiceJs, pos: int) -> tuple[str, int, int] | None:
    """(nome, inizio, fine) dell'espressione che contiene la posizione: la variabile, la proprieta' o la funzione che la
    restituisce."""
    da = max(0, pos - 300)
    for m in reversed(list(_RICEVE_JS.finditer(js.maschera, da, pos))):
        fine = js.fine_espressione(m.end())
        if fine > pos:
            nome = next((g for g in m.groups() if g), None) or next((f.nome for f in js.attorno(pos) if f.nome), "")
            return (nome, m.end(), fine) if nome else None
    return None


def _codici_js(rel: str, codice: str, js: list[CodiceJs]) -> list[Finding]:
    out: list[Finding] = []
    visti: set[int] = set()
    for m in _FONTE_JS.finditer(codice):
        riga_ = riga(codice, m.start())
        if riga_ in visti:
            continue
        if not js:
            js.append(CodiceJs(codice))
        trovato = _chi_riceve_js(js[0], m.start())
        tipo = _tipo_codice(trovato[0]) if trovato else None
        if trovato is None or tipo is None:
            continue
        fonte = _fonte_js(codice[trovato[1]:trovato[2]])
        attorno = js[0].attorno(m.start())
        contesto = codice[max(0, attorno[0].inizio - 120):attorno[0].a] if attorno else ""
        if fonte is None or (fonte == _CONTA and tipo != "certo") or not _vale(tipo, contesto):
            continue
        visti.add(riga_)
        out.append(_prevedibile(rel, riga_, trovato[0], fonte))
    return out


def analizza_py(rel: str, testo: str, albero: ast.Module, alias: dict[str, str], gia: set[int]) -> list[Finding]:
    """`gia`: le righe dove `cripto-random-segreto` ha gia' parlato."""
    riserve = _riserve_py(rel, albero, alias) if _AMBIENTE_PY.search(testo) else []
    return riserve + [f for f in _codici_py(rel, testo, albero, alias) if f.line not in gia]


def analizza_js(rel: str, codice: str, gia: set[int]) -> list[Finding]:
    js: list[CodiceJs] = []  # la forma del file si legge solo se serve
    return _riserve_js(rel, codice, js) + [f for f in _codici_js(rel, codice, js) if f.line not in gia]
