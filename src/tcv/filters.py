"""Context-aware triage.

Every filter explains itself: a finding is never silently dropped. Suppressed
findings stay in the report with the reason, so a human can disagree.
"""

from __future__ import annotations

import re

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.lingua import M_, tr, unisci
from tcv.models import Category, Finding, Severity, Status
from tcv.letture import righe

# Keyword found in a rule id -> Python modules that make the rule relevant.
FRAMEWORK_MODULES: dict[str, tuple[str, ...]] = {
    "sqlalchemy": ("sqlalchemy", "sqlmodel"),
    "django": ("django",),
    "flask": ("flask",),
    "fastapi": ("fastapi", "starlette"),
    "jinja2": ("jinja2", "flask"),
    "pymongo": ("pymongo", "motor"),
    "mongo": ("pymongo", "motor", "mongoengine"),
    "psycopg": ("psycopg", "psycopg2"),
    "psycopg2": ("psycopg", "psycopg2"),
    "mysql": ("mysql", "pymysql", "mysqldb"),
    "boto3": ("boto3", "botocore"),
    "paramiko": ("paramiko",),
    "tornado": ("tornado",),
    "aiohttp": ("aiohttp",),
    "pyramid": ("pyramid",),
    "sanic": ("sanic",),
    "requests": ("requests",),
    "lxml": ("lxml",),
    "pyyaml": ("yaml",),
}

_ASSERT_RULES = {"B101", "S101"}
# Difetti che al massimo bloccano o rallentano il programma: consumo di risorse, ReDoS, cicli e ricorsioni senza fine,
# memoria non liberata, archivi compressi a bomba, stallo.
CWE_BLOCCO = {"CWE-400", "CWE-770", "CWE-1333", "CWE-835", "CWE-674", "CWE-1050", "CWE-407", "CWE-405", "CWE-409",
              "CWE-1176", "CWE-833", "CWE-401"}


def solo_blocco(f: Finding) -> str | None:
    """Perche' l'avviso tocca solo la disponibilita' (il programma si blocca o rallenta), o None: tutti i CWE sono di
    quel tipo, o il vettore CVSS dice nessun danno a riservatezza e integrita' (C:N/I:N)."""
    if f.cwe and set(f.cwe) <= CWE_BLOCCO:
        return ", ".join(sorted(f.cwe))
    v = f.cvss or ""
    if v.startswith("CVSS:3") and "/C:N" in v and "/I:N" in v:
        return "CVSS C:N/I:N"
    if v.startswith("CVSS:4") and all(x in v for x in ("/VC:N", "/VI:N", "/SC:N", "/SI:N")):
        return "CVSS VC:N/VI:N"
    return None
_WEAK_HASH_RULES = {"B303", "B324", "S303", "S324"}
_WEAK_HASH_KEYWORDS = ("md5", "sha1", "insecure-hash", "weak-hash", "insecure-hash-algorithm")
_TOKEN_SPLIT = re.compile(r"[.\-_/]")


def _source_line(ctx: ProjectContext, f: Finding, piu: int = 0) -> str:
    """La riga del risultato (e le `piu` righe dopo, per le chiamate scritte su piu' righe)."""
    if not f.path or not f.line:
        return ""
    try:
        lines = righe((ctx.root / f.path).read_text(encoding="utf-8", errors="replace"))
        return "\n".join(lines[f.line - 1:f.line + piu]) if 0 < f.line <= len(lines) else ""
    except OSError:
        return ""


def apply_config_suppressions(findings: list[Finding], cfg: Config, root=None) -> None:
    from tcv.scadenze import scaduta
    for f in findings:
        for s in cfg.suppressions:
            if s.matches(f.rule_id, f.path, f.tool):
                passata = scaduta(s.scade, root) if s.scade and root is not None else None
                if passata:
                    f.nota(M_("Soppressione di .tcv.toml {passata}: l'avviso e' tornato ({reason})", passata=passata, reason=s.reason))
                    continue
                if s.fino_alla_correzione and f.fixed_in:
                    f.nota(M_("Soppressione di .tcv.toml decaduta: e' uscita la versione corretta {fixed_in} ({reason})", fixed_in=f.fixed_in, reason=s.reason))
                    continue
                f.suppress(M_("regola soppressa in .tcv.toml: {motivo}", motivo=s.reason)
                           + (M_(" (fino a {scade})", scade=s.scade) if s.scade else "")
                           + (M_(" (fino alla versione corretta)") if s.fino_alla_correzione else ""))
                break


def _ignorate_osv(root, files: list[str]) -> dict[str, list[tuple[str, str, str | None]]]:
    """[[IgnoredVulns]] degli osv-scanner.toml del progetto: cartella -> [(id, motivo, scadenza)]. Come per
    osv-scanner, un file vale per i file di dipendenze della sua cartella (non delle sottocartelle)."""
    import tomllib
    out: dict[str, list[tuple[str, str, str | None]]] = {}
    for rel in files:
        if rel.rsplit("/", 1)[-1] != "osv-scanner.toml":
            continue
        try:
            dati = tomllib.loads((root / rel).read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        cartella = rel.rsplit("/", 1)[0] if "/" in rel else ""
        for v in dati.get("IgnoredVulns") or []:
            if isinstance(v, dict) and v.get("id"):
                fino = v.get("effectiveUntil") or v.get("ignoreUntil")
                out.setdefault(cartella, []).append((str(v["id"]).upper(), str(v.get("reason") or "").strip(),
                                                     str(fino)[:10] if fino else None))
    return out


def apply_osv_ignored(findings: list[Finding], ctx: ProjectContext) -> None:
    """L'accettazione del rischio scritta per osv-scanner vale anche per gli stessi avvisi visti da trivy o
    pip-audit: soppressi con il motivo, fino alla scadenza (effectiveUntil), poi tornano con una nota."""
    from datetime import UTC, datetime
    regole = _ignorate_osv(ctx.root, ctx.files)
    if not regole:
        return
    oggi = datetime.now(UTC).date().isoformat()
    for f in findings:
        if f.category is not Category.DEPENDENCY or f.status is Status.SUPPRESSED or not f.path:
            continue
        cartella = f.path.rsplit("/", 1)[0] if "/" in f.path else ""
        ids = {f.rule_id.upper(), *(a.upper() for a in f.aliases)}
        for vid, motivo, fino in regole.get(cartella, []):
            if vid not in ids:
                continue
            if fino and fino < oggi:
                f.nota(M_("Eccezione di osv-scanner.toml scaduta il {fino}: l'avviso e' tornato", fino=fino)
                               + (f" ({motivo})" if motivo else ""))
            else:
                f.suppress(M_("rischio accettato in osv-scanner.toml ([[IgnoredVulns]])")
                           + (f": {motivo}" if motivo else "") + (M_(" (fino al {fino})", fino=fino) if fino else ""))
            break


def suppress_asserts_in_tests(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        if f.rule_id in _ASSERT_RULES and ctx.is_test_path(f.path):
            f.suppress(M_("assert in un file di test (uso normale nei collaudi)"))


def suppress_framework_mismatch(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        if f.status is Status.SUPPRESSED or f.tool != "opengrep":
            continue
        if not (f.path or "").endswith((".py", ".pyw")):
            continue
        tokens = set(_TOKEN_SPLIT.split(f.rule_id.lower()))
        for keyword, modules in FRAMEWORK_MODULES.items():
            if keyword in tokens and not any(ctx.imports_module(m) for m in modules):
                f.suppress(
                    M_("la regola riguarda '{keyword}', ma il progetto non importa {moduli}", keyword=keyword, moduli=" / ".join(modules))
                )
                break


def review_weak_hashes(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        if f.status is Status.SUPPRESSED:
            continue
        rid = f.rule_id.lower()
        if f.rule_id not in _WEAK_HASH_RULES and not any(k in rid for k in _WEAK_HASH_KEYWORDS):
            continue
        if "usedforsecurity=false" in _source_line(ctx, f, 3).split("hexdigest")[0].replace(" ", "").lower():
            f.suppress(M_("hash dichiarato non crittografico (usedforsecurity=False)"))
        elif f.severity.rank > Severity.LOW.rank:
            f.downgrade(
                M_("MD5/SHA1 sono deboli solo per password, firme e token; per nomi di file o deduplica non e' un problema. Verificare l'uso."),
                steps=f.severity.rank - Severity.LOW.rank,
            )


def downgrade_in_tests(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        if f.status is not Status.ACTIVE or f.category is not Category.SECURITY:
            continue
        if ctx.is_test_path(f.path):
            f.downgrade(M_("si trova in codice di test, non in produzione"))
        elif f.esempio:
            f.downgrade(M_("si trova in esempi, dati dei collaudi o documentazione: non arriva a chi usa il programma"))


def mark_tests(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        f.in_test = ctx.is_test_path(f.path)
        if not f.in_test and ctx.is_example_path(f.path):
            f.esempio = f.in_test = True  # contano come i collaudi


# ------------------------------------------------- schemi noti di falsi positivi
# Ogni regola spiega perche' nella nota del risultato: niente sparisce in silenzio.
_SUBPROCESS_INFO = {
    "B404": M_("importare subprocess non e' un problema: conta come lo si chiama"),
    "B603": M_("comando passato come lista, senza shell: gli argomenti non passano dalla shell"),
    "B607": M_("il programma si cerca nel PATH: e' un rischio solo se altri possono cambiare il PATH"),
}
_LOCALE = re.compile(r"""["'f]?["']?(https?://)(127\.0\.0\.1|localhost|\[::1\])\b""", re.I)
_PLACEHOLDER = re.compile(r"""\?|%s|%\(\w+\)s|(?<![:\w]):[a-z_]\w*""", re.I)
_URL_RULES = {"B310", "S310"}
_SQL_RULES = {"B608", "S608"}
_PASS_RULES = {"B110", "S110", "B112", "S112"}


def _norm(f: Finding) -> str:
    """S110 di ruff e B110 di bandit sono la stessa regola."""
    return "B" + f.rule_id[1:] if f.tool == "ruff" and re.fullmatch(r"S\d{3}", f.rule_id) else f.rule_id


def _window(ctx: ProjectContext, f: Finding, after: int = 4) -> list[str]:
    if not f.path or not f.line:
        return []
    try:
        lines = righe((ctx.root / f.path).read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []
    return lines[f.line - 1:f.line + after]


def _file_lines(ctx: ProjectContext, f: Finding) -> list[str]:
    try:
        return righe((ctx.root / f.path).read_text(encoding="utf-8", errors="replace")) if f.path else []
    except OSError:
        return []


def _assigned(lines: list[str], before: int, name: str, back: int = 15) -> str | None:
    """Il lato destro dell'ultima assegnazione `name = ...` nelle righe prima (con le due seguenti)."""
    for i in range(before - 2, max(before - 2 - back, -1), -1):
        m = re.match(rf"\s*{re.escape(name)}\s*=(?!=)\s*(.*)$", lines[i])
        if m:
            return " ".join([m.group(1), *lines[i + 1:i + 3]])
    return None


def _constant(lines: list[str], name: str) -> str | None:
    """Il valore di una costante del modulo (`NOME = ...` a inizio riga)."""
    for r in lines:
        m = re.match(rf"{re.escape(name)}\s*(?::[^=]+)?=(?!=)\s*(.+)$", r)
        if m:
            return m.group(1)
    return None


_LITERAL_URL = re.compile(r"""^\(?\s*(?:[rfbu]{0,2})["']([a-z]+)://""", re.I)


def _url_origin(ctx: ProjectContext, f: Finding) -> str | None:
    """Da dove viene l'indirizzo aperto: "locale", "fisso" (schema http/https scritto nel codice) o None.

    Segue il primo argomento di urlopen/Request indietro di qualche passo (una variabile assegnata
    poco sopra, una costante del file), senza indovinare: se non arriva a un testo scritto nel codice, None.
    """
    lines = _file_lines(ctx, f)
    if not f.line or f.line > len(lines) or "urlopen(" not in lines[f.line - 1]:
        return None
    expr: str | None = lines[f.line - 1].split("urlopen(", 1)[1]
    for _ in range(4):
        if expr is None:
            return None
        expr = expr.strip()
        for pre in ("urllib.request.Request(", "request.Request(", "Request("):
            if expr.startswith(pre):
                expr = expr[len(pre):].strip()
                break
        m = _LITERAL_URL.match(expr)
        if m:
            if m.group(1).lower() not in ("http", "https"):
                return None
            return "locale" if _LOCALE.search(expr.split(",")[0]) else "fisso"
        nome = re.match(r"\(?\s*([A-Za-z_]\w*)", expr)
        if not nome:
            return None
        n = nome.group(1)
        expr = _constant(lines, n) if n.isupper() else _assigned(lines, f.line, n)
    return None


def _sql_with_placeholders(ctx: ProjectContext, f: Finding) -> bool:
    """I valori passano come parametri: nella query ci sono segnaposto (?, %s, :nome), scritti li' o in
    una variabile messa poco sopra (segni = ",".join("?" * n))."""
    testo = " ".join(_window(ctx, f))
    stringhe = re.findall(r"""(?:[rfbu]{0,2})("[^"]*"|'[^']*')""", testo, re.I)
    if any(_PLACEHOLDER.search(s) for s in stringhe):
        return True
    lines = _file_lines(ctx, f)
    for nome in set(re.findall(r"\{([A-Za-z_]\w*)\}", testo)):
        rhs = _assigned(lines, f.line or 0, nome, back=30)
        if rhs and any(re.search(r"\?|%s", s) for s in re.findall(r"""("[^"]*"|'[^']*')""", rhs)):
            return True
    return _pezzi_con_i_valori(lines, f.line or 0)


_INIZIO_FUNZIONE = re.compile(r"\s*(?:async\s+)?def\s")
_CON_SEGNAPOSTO = re.compile(r"""(?:[rfbu]{0,2})("[^"]*\?[^"]*"|'[^']*\?[^']*'|"[^"]*%s[^"]*"|'[^']*%s[^']*')""", re.I)


def _pezzi_con_i_valori(lines: list[str], riga: int) -> bool:
    """I pezzi messi nella query arrivano insieme ai loro valori, nella stessa funzione: `sql, valori = pezzo(...)`
    con i valori passati come parametri nella chiamata (`tuple(valori)`, `*valori`), oppure un elenco di condizioni
    riempito con i segnaposto (`dove.append("a = ?")` e poi `' AND '.join(dove)`)."""
    dopo = []
    for r in lines[max(riga - 1, 0):riga + 9]:  # la query e la chiamata, fino alla funzione dopo
        if dopo and _INIZIO_FUNZIONE.match(r):
            break
        dopo.append(r)
    testo = " ".join(dopo)
    campi = {n for e in re.findall(r"\{([^{}]+)\}", testo) for n in re.findall(r"[A-Za-z_]\w*", e)}
    for i in range(min(riga - 2, len(lines) - 1), max(riga - 42, -1), -1):
        r = lines[i]
        tupla = re.match(r"\s*(\w+(?:\s*,\s*\w+)+)\s*=(?!=)", r)
        if tupla and i >= riga - 32:
            parti = [x.strip() for x in tupla.group(1).split(",")]
            for pezzo in (x for x in parti if x in campi):
                for altro in (x for x in parti if x != pezzo):
                    if re.search(rf"(?:\btuple\(|\blist\(|\*)\s*{altro}\b|[(,]\s*{altro}\s*[,)]", testo):
                        return True
        elenco = re.match(r"\s*(\w+)\s*(?:\.(?:append|extend|insert)\s*\(|\+=)", r)
        if elenco and elenco.group(1) in campi and _CON_SEGNAPOSTO.search(r):
            return True
        if _INIZIO_FUNZIONE.match(r):
            break
    return False


def _commented_except(ctx: ProjectContext, f: Finding) -> bool:
    """Errore ignorato con il motivo scritto accanto (un commento su except o su pass/continue)."""
    righe = _window(ctx, f, after=2)
    blocco = []
    for r in righe:
        blocco.append(r)
        if re.match(r"\s*(pass|continue)\b", r):
            break
    return any("#" in r.split('"')[0].split("'")[0] for r in blocco)


def explain_known_patterns(findings: list[Finding], ctx: ProjectContext) -> None:
    for f in findings:
        if f.status is Status.SUPPRESSED or f.tool not in ("bandit", "ruff", "opengrep"):
            continue
        rule = _norm(f)
        rid = f.rule_id.lower()
        if rule in _SUBPROCESS_INFO and f.severity.rank > Severity.INFO.rank:
            f.downgrade(_SUBPROCESS_INFO[rule], steps=f.severity.rank - Severity.INFO.rank)
        elif "insecure-request" in rid and _LOCALE.search(" ".join(_window(ctx, f, after=1))):
            f.suppress(M_("http senza s verso 127.0.0.1 / localhost: i dati non escono dal computer"))
        elif (rule in _URL_RULES or "urllib" in rid) and (origine := _url_origin(ctx, f)):
            f.suppress(M_("l'indirizzo e' locale (127.0.0.1 / localhost): non lo sceglie chi sta fuori")
                       if origine == "locale" else
                       M_("l'indirizzo e' scritto nel codice con lo schema http/https: non puo' diventare file://"))
        elif (rule in _SQL_RULES or "formatted-sql" in rid or "sql-injection" in rid) \
                and f.severity.rank > Severity.LOW.rank and _sql_with_placeholders(ctx, f):
            f.downgrade(M_("i valori passano come parametri (?, %s); nel testo della query restano solo pezzi come nomi di colonna o elenchi di segnaposto: va controllato che non vengano da fuori"))
        elif rule in _PASS_RULES and f.severity.rank > Severity.INFO.rank and _commented_except(ctx, f):
            f.downgrade(M_("errore ignorato di proposito, con il motivo scritto accanto"),
                        steps=f.severity.rank - Severity.INFO.rank)
        elif rule == "B604" and (chi := _shell_senza_processi(ctx, f)):
            f.suppress(M_("shell= e' un argomento di {funzione} ({dove}), una funzione del progetto che non avvia "
                          "processi: nessuna shell parte", funzione=chi[0], dove=chi[1]))


# ------------------------------------------------------------------ B604: shell= a una funzione qualunque
# Chiamate che avviano un processo (nome pieno, risolti gli import). Un metodo con uno di questi nomi su un oggetto
# che non si conosce conta lo stesso.
_AVVIANO = re.compile(r"^(?:subprocess\.|asyncio\.create_subprocess_|os\.(?:system|popen|startfile|exec\w*|spawn\w*|"
                      r"posix_spawn\w*)$|pexpect\.|pty\.spawn$|sh\.|plumbum\.|invoke\.|fabric\.|commands\.)")
_METODI_CHE_AVVIANO = {"Popen", "check_output", "check_call", "getoutput", "getstatusoutput", "create_subprocess_exec",
                       "create_subprocess_shell", "system", "popen", "spawn", "startfile"}


def _shell_senza_processi(ctx: ProjectContext, f: Finding) -> tuple[str, str] | None:
    """(funzione, file:riga) se la chiamata con shell= sulla riga del risultato va a una funzione del progetto che non
    avvia processi, ne' da sola ne' con le funzioni del progetto che chiama (fino a otto passi), e non passa shell= a
    funzioni che non si trovano. Altrimenti None: chi avvia processi, un metodo, una libreria esterna restano."""
    import ast
    if not f.path or not f.line or not f.path.endswith((".py", ".pyw")):
        return None
    moduli = _ModuliPy(ctx)
    albero = moduli.albero(f.path)
    if albero is None:
        return None
    chiamate = [c for c in ast.walk(albero) if isinstance(c, ast.Call) and any(k.arg == "shell" for k in c.keywords)
                and c.lineno <= f.line <= (c.end_lineno or c.lineno)]
    if not chiamate:
        return None
    chiamata = min(chiamate, key=lambda c: (c.end_lineno or c.lineno) - c.lineno)
    if not isinstance(chiamata.func, ast.Name):
        return None
    trovata = moduli.definizione(f.path, chiamata.func.id)
    if trovata is None or moduli.avvia(*trovata, profondita=8):
        return None
    rel, funzione = trovata
    return chiamata.func.id, f"{rel}:{funzione.lineno}"


class _ModuliPy:
    """Gli alberi dei file Python del progetto e dove sono definite le funzioni, per seguire le chiamate."""

    def __init__(self, ctx: ProjectContext):
        self.ctx = ctx
        self._alberi: dict[str, object] = {}
        self._avvia: dict[tuple[str, int], bool] = {}

    def albero(self, rel: str):
        import ast
        if rel not in self._alberi:
            try:
                self._alberi[rel] = ast.parse((self.ctx.root / rel).read_text(encoding="utf-8", errors="replace"))
            except (OSError, SyntaxError, ValueError):
                self._alberi[rel] = None
        return self._alberi[rel]

    def _file_del_modulo(self, rel: str, modulo: str, livello: int) -> str | None:
        from pathlib import PurePosixPath
        if livello:
            base = list(PurePosixPath(rel).parent.parts)
            base = base[:len(base) - (livello - 1)] if livello > 1 else base
            parti = [*base, *(modulo.split(".") if modulo else [])]
        else:
            parti = modulo.split(".")
        for radice in ("", "src/"):
            for candidato in (radice + "/".join(parti) + ".py", radice + "/".join(parti) + "/__init__.py"):
                if (self.ctx.root / candidato).is_file():
                    return candidato
        return None

    def definizione(self, rel: str, nome: str):
        """(file, FunctionDef) della funzione `nome` usata in `rel`: definita li' o importata da un file del progetto."""
        import ast
        albero = self.albero(rel)
        if albero is None:
            return None
        for nodo in albero.body:
            if isinstance(nodo, (ast.FunctionDef, ast.AsyncFunctionDef)) and nodo.name == nome:
                return rel, nodo
            if isinstance(nodo, ast.ImportFrom):
                for a in nodo.names:
                    if (a.asname or a.name) == nome:
                        altro = self._file_del_modulo(rel, nodo.module or "", nodo.level)
                        return self.definizione(altro, a.name) if altro and altro != rel else None
        return None

    def _nome_pieno(self, rel: str, nodo) -> str:
        import ast
        parti = []
        while isinstance(nodo, ast.Attribute):
            parti.append(nodo.attr)
            nodo = nodo.value
        if not isinstance(nodo, ast.Name):
            return ""
        testa = nodo.id
        albero = self.albero(rel)
        for imp in (albero.body if albero is not None else []):
            if isinstance(imp, ast.Import):
                for a in imp.names:
                    if (a.asname or a.name.split(".")[0]) == nodo.id:
                        testa = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(imp, ast.ImportFrom) and not imp.level:
                for a in imp.names:
                    if (a.asname or a.name) == nodo.id:
                        testa = f"{imp.module}.{a.name}"
        return ".".join([testa, *reversed(parti)])

    def avvia(self, rel: str, funzione, profondita: int) -> bool:
        """La funzione avvia (o puo' avviare) un processo: chiama subprocess, os.system e simili, una funzione del
        progetto che lo fa, o passa shell= a una funzione che non si trova. Oltre `profondita` passi: si'."""
        chiave = (rel, funzione.lineno)
        if chiave not in self._avvia:
            self._avvia[chiave] = False  # una funzione che richiama se stessa non avvia nulla per questo
            self._avvia[chiave] = profondita < 0 or self._avvia_corpo(rel, funzione, profondita)
        return self._avvia[chiave]

    def _avvia_corpo(self, rel: str, funzione, profondita: int) -> bool:
        import ast
        for nodo in ast.walk(funzione):
            if not isinstance(nodo, ast.Call):
                continue
            nome = self._nome_pieno(rel, nodo.func)
            ultimo = nome.rsplit(".", 1)[-1]
            if _AVVIANO.match(nome) or (isinstance(nodo.func, ast.Attribute) and ultimo in _METODI_CHE_AVVIANO):
                return True
            passa_shell = any(k.arg == "shell" or k.arg is None for k in nodo.keywords)
            if isinstance(nodo.func, ast.Name):
                trovata = self.definizione(rel, nodo.func.id)
                if trovata is not None:
                    if trovata[1] is not funzione and self.avvia(*trovata, profondita - 1):
                        return True
                    continue
            if any(k.arg == "shell" for k in nodo.keywords) or (passa_shell and isinstance(nodo.func, ast.Name)):
                return True  # shell= (o **opzioni) a una funzione che non si trova
        return False


def _usa_mypy(ctx: ProjectContext) -> bool:
    """Il progetto dichiara di controllare i tipi con mypy (una configurazione di mypy)."""
    if (ctx.root / "mypy.ini").is_file() or (ctx.root / ".mypy.ini").is_file():
        return True
    for nome, sezione in (("setup.cfg", "[mypy"), ("pyproject.toml", "[tool.mypy")):
        try:
            if sezione in (ctx.root / nome).read_text(encoding="utf-8", errors="replace"):
                return True
        except OSError:
            continue
    return False


def soften_mypy_without_config(findings: list[Finding], ctx: ProjectContext) -> None:
    """In un progetto che non usa mypy (o pyright) i suoi avvisi sono suggerimenti sui tipi, non difetti dichiarati.
    mypy gira sempre: senza la sua configurazione i risultati passano a info (restano nel report, non nei numeri del
    riassunto). pyright gira solo se chiesto: senza configurazione del progetto scende di un gradino."""
    from tcv.tools.pytypes import usa_pyright

    for strumento, usa, dove, minimo in (("mypy", lambda: _usa_mypy(ctx), "mypy.ini, [tool.mypy]", 0),
                                         ("pyright", lambda: usa_pyright(ctx.root),
                                          "pyrightconfig.json, [tool.pyright]", 1)):
        trovati = [f for f in findings
                   if f.tool == strumento and f.status is Status.ACTIVE and f.severity.rank > minimo]
        if trovati and not usa():
            for f in trovati:
                f.downgrade(M_("il progetto non configura {strumento} ({dove}): un errore di tipo qui e' un indizio, non un difetto dichiarato", strumento=strumento, dove=dove),
                            steps=f.severity.rank if strumento == "mypy" else 1)


# Chiavi che stanno nel codice pubblico di un servizio e non sono segreti: si riconoscono dall'impronta SHA-256
# (cosi' la chiave non e' scritta qui), con il perche'.
CHIAVI_PUBBLICHE = {
    "83f395c814a1d173ddd06db410984fe2dc36f4f393c5e6eddd6db93f69cc1182":
        M_("la chiave pubblica di Google Traduttore per il web (client gtx), nel codice open source di Vencord e "
           "di molte estensioni"),
}
_CHIAVE_GOOGLE = re.compile(r"AIza[0-9A-Za-z_\-]{35}")


def explain_public_keys(findings: list[Finding], ctx: ProjectContext) -> None:
    """Segreti che non lo sono: chiavi pubbliche note, e le chiavi di Google nella configurazione web di Firebase."""
    import hashlib

    for f in findings:
        if f.status is Status.SUPPRESSED or f.category is not Category.SECRET or not f.path or not f.line:
            continue
        righe = _file_lines(ctx, f)
        if not 0 < f.line <= len(righe):
            continue
        chiavi = _CHIAVE_GOOGLE.findall(righe[f.line - 1])
        note = [CHIAVI_PUBBLICHE.get(hashlib.sha256(k.encode()).hexdigest()) for k in chiavi]
        if note and all(note):
            f.suppress(M_("{chiave}: e' nel codice di tutti i client di quel servizio, non e' un segreto", chiave=note[0]))
        elif chiavi and re.search(r"\bapiKey\b", righe[f.line - 1]) and re.search(
                r"firebase", " ".join(righe[max(0, f.line - 12):f.line + 3]), re.I):
            if f.severity.rank > Severity.LOW.rank:
                f.downgrade(M_("configurazione web di Firebase: la chiave API e' pubblica per natura (la usa il browser); conta che le regole di Firebase e le limitazioni della chiave siano strette"),
                            steps=f.severity.rank - Severity.LOW.rank)


_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
# Cio' che porta dentro un file JavaScript dati scelti da altri: un server o una richiesta HTTP, l'indirizzo
# della pagina, i messaggi tra finestre, l'IPC di Electron, i dati scaricati.
_INGRESSI_RETE = re.compile(
    r"\b(?:req|request)\s*\.\s*(?:query|body|params|headers|cookies|url|originalUrl|path|files?)\b"
    r"|\bctx\s*\.\s*(?:request|query|params)\b"
    r"|\bcreateServer\s*\(|\bexpress\s*\(|\bfastify\s*\(|\bnew\s+Koa\b|\bnew\s+Hono\b|\bWebSocketServer\b"
    r"|\b(?:app|router|server|fastify)\s*\.\s*(?:get|post|put|patch|delete|all|use|route|register)\s*\("
    r"|\b(?:location|document)\s*\.\s*(?:search|hash|href|URL|referrer|pathname)\b|\bsearchParams\b"
    r"|addEventListener\s*\(\s*['\"]message|\.onmessage\b|\bipcMain\s*\.\s*(?:on|handle)\b"
    r"|\bfetch\s*\(|\baxios\b|\bgot\s*\(|\bhttps?\s*\.\s*(?:get|request)\s*\(|\bnew\s+WebSocket\s*\("
    r"|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|loader|action)\b|\bNextRequest\b")
# Regole di Semgrep che descrivono un rischio solo se chi sta fuori sceglie il valore (percorso, espressione)
_SOLO_CON_INGRESSI = ("path-join-resolve-traversal", "detect-non-literal-regexp", "detect-non-literal-fs-filename")
_ESCAPE_REGEXP = re.compile(r"\$&|escapeReg|escape_?regex|escapeStringRegexp|escapeRegExp", re.I)


def explain_local_js(findings: list[Finding], ctx: ProjectContext) -> None:
    """JavaScript/TypeScript: le regole che vogliono un valore scelto da altri, in un file che non riceve niente
    dalla rete (uno script, un hook, uno strumento da terminale), scendono a info con il perche'."""
    ingressi: dict[str, bool] = {}
    for f in findings:
        if f.status is Status.SUPPRESSED or not f.path or not f.path.lower().endswith(_JS):
            continue
        rid = f.rule_id.lower()
        generica = rid.endswith(_SOLO_CON_INGRESSI) and f.tool == "opengrep"
        propria = rid == "tcv-js-external-to-path"
        if not (generica or propria) or f.severity is Severity.INFO:
            continue
        righe = _file_lines(ctx, f)
        if rid.endswith("detect-non-literal-regexp") and f.line and _ESCAPE_REGEXP.search(
                "\n".join(righe[max(0, f.line - 4):f.line])):
            f.downgrade(M_("il testo passa per l'escape dei caratteri speciali prima di diventare un'espressione regolare"), steps=f.severity.rank)
            continue
        if f.path not in ingressi:
            ingressi[f.path] = bool(_INGRESSI_RETE.search("\n".join(righe)))
        if ingressi[f.path]:
            continue
        perche = (M_("i dati arrivano dal terminale o dall'ambiente, che sceglie chi lancia il programma")
                  if propria else M_("regola di revisione di Semgrep: il valore non lo sceglie chi sta fuori"))
        f.downgrade(M_("{perche}; nel file non c'e' nessun ingresso dalla rete (server o richieste HTTP, fetch, indirizzo della pagina, messaggi, IPC di Electron)", perche=perche), steps=f.severity.rank)


_SENZA_SHELL = re.compile(r"\b(?:spawn|spawnSync|execFile|execFileSync|fork)\s*\(")


def explain_child_process_without_shell(findings: list[Finding], ctx: ProjectContext) -> None:
    """JavaScript: spawn/execFile con gli argomenti in una lista e senza shell non permettono di iniettare comandi
    (come subprocess con una lista in Python); resta da sapere quale programma si lancia."""
    for f in findings:
        if (f.status is Status.SUPPRESSED or f.tool != "opengrep" or not f.line
                or not f.rule_id.lower().endswith("detect-child-process") or f.severity is Severity.INFO):
            continue
        righe = _file_lines(ctx, f)
        testo = "\n".join(righe[f.line - 1:f.line + 12])
        m = _SENZA_SHELL.search(righe[f.line - 1] if 0 < f.line <= len(righe) else "")
        if not m:
            continue
        livello, fine = 0, len(testo)
        for j in range(m.end() - 1, len(testo)):  # fino alla parentesi che chiude la chiamata
            livello += {"(": 1, ")": -1}.get(testo[j], 0)
            if livello == 0:
                fine = j
                break
        if not re.search(r"\bshell\s*:\s*(?!false\b)", testo[m.start():fine]):
            f.downgrade(M_("spawn/execFile con gli argomenti in una lista e senza shell: niente iniezione di comandi (resta da controllare quale programma si lancia)"), steps=f.severity.rank)


# Codice che non si scrive a mano: generato da un compilatore o da uno strumento, o copiato da una libreria.
_GENERATO_PERCORSO = re.compile(
    r"(?:^|/)(?:vendor|vendored|third[_-]?party|thirdparty)/|\.min\.(?:js|css|mjs)$|\.bundle\.js$"
    r"|_pb2(?:_grpc)?\.py$|\.pb\.go$|\.g\.dart$|\.designer\.cs$|\.generated\.\w+$", re.I)
# nell'intestazione, in una riga di commento
_GENERATO_COMMENTO = re.compile(
    r"^\s*(?://|#|/?\*+|<!--|--|;)[\s!]*(?:@generated\b|Code generated .{0,80}DO NOT EDIT|<auto-generated"
    r"|This file (?:is|was) (?:auto(?:matically)?[- ])?generated|Generated by the protocol buffer compiler"
    r"|For license information please see)", re.I | re.M)
# nei bundle e nel codice prodotto da Emscripten si ripetono molte volte
_GENERATO_BUNDLE = re.compile(r"__webpack_require__|\bASM_CONSTS\b|\bwasmMemory\b")


def _generato(ctx: ProjectContext, rel: str) -> str | None:
    """Perche' il file e' generato o di terzi, o None."""
    try:
        with open(ctx.root / rel, "rb") as fh:
            testo = fh.read(2_000_000).decode("utf-8", "replace")
    except OSError:
        testo = ""
    return motivo_generato(rel, testo)


def motivo_generato(rel: str, testo: str) -> str | None:
    """Come _generato, dal testo gia' letto."""
    if _GENERATO_PERCORSO.search(rel):
        return M_("file di una libreria copiata o minificato (dal nome)")
    m = _GENERATO_COMMENTO.search("\n".join(testo[:8192].splitlines()[:15]))  # nelle prime righe
    if m:
        return M_("codice generato («{inizio}»)", inizio=m.group(0).strip()[:50])
    if len(_GENERATO_BUNDLE.findall(testo)) >= 5:
        return M_("codice prodotto da un bundler o da Emscripten")
    righe = testo.count("\n") + 1
    if len(testo) > 20_000 and len(testo) / righe > 1000:
        return M_("codice minificato (poche righe lunghissime)")
    return None


def explain_generated(findings: list[Finding], ctx: ProjectContext) -> None:
    """Avvisi nel codice generato o copiato da una libreria: si correggono alla fonte (aggiornando la libreria o
    rigenerando), non nel file. Scendono a info; i segreti restano (un segreto in un bundle e' vero)."""
    visti: dict[str, str | None] = {}
    for f in findings:
        if f.status is Status.SUPPRESSED or not f.path or f.severity is Severity.INFO or f.category in (
                Category.SECRET, Category.DEPENDENCY):
            continue
        if f.path not in visti:
            visti[f.path] = _generato(ctx, f.path)
        if visti[f.path]:
            f.downgrade(M_("{perche}: si corregge alla fonte, aggiornando la libreria o rigenerando il file", perche=visti[f.path]),
                        steps=f.severity.rank)


# ------------------------------------------------------------ Python: quattro casi riconosciuti
_SQL_INTERPOLATI = re.compile(r"\{([A-Za-z_]\w*)\}")
_COSTANTE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_TRIPLE = ('"' * 3, "'" * 3)


def _istruzione(righe: list[str], riga: int, massimo: int = 12) -> str:
    """Il testo dell'istruzione che comincia alla riga data (fino a parentesi e virgolette triple chiuse)."""
    testo, livello, triple = "", 0, False
    for r in righe[riga - 1:riga - 1 + massimo]:
        testo += r + "\n"
        if (r.count(_TRIPLE[0]) + r.count(_TRIPLE[1])) % 2 == 1:
            triple = not triple
        livello += r.count("(") + r.count("[") - r.count(")") - r.count("]")
        if livello <= 0 and not triple:
            break
    return testo


def _nome_fisso(righe: list[str], riga: int, nome: str) -> str | None:
    """Da dove viene `nome`, se da un elenco fisso: un ciclo su una costante o su un elenco scritto li',
    o un controllo `if nome not in (...)` poco sopra."""
    n = re.escape(nome)
    for r in reversed(righe[max(0, riga - 16):riga]):
        m = re.search(rf"\bfor\s+\(?\s*{n}\b(?:\s*,\s*\w+)?\s*\)?\s+in\s+(.+?):\s*(?:#.*)?$", r)
        if m:
            sorgente = m.group(1).strip()
            base = re.sub(r"\.(?:items|keys|values)\(\)$", "", sorgente)
            if _COSTANTE.match(base.split(".")[-1]) or re.match(r"^[\(\[\{]\s*[\"'\d].*[\)\]\}]$", base):
                return M_("{nome} da {sorgente}", nome=nome, sorgente=sorgente)
            # un elenco scritto a mano: comincia con un testo o un numero (non una comprensione da altri dati)
            scritta = re.compile(rf"^\s*{re.escape(base)}\s*=\s*[\{{\[\(]\s*(?:[\"']|\d|$)")
            if any(scritta.search(x) for x in righe[max(0, riga - 30):riga]):
                return M_("{nome} da {base}, scritto poco sopra", nome=nome, base=base)
            return None
        if re.search(rf"\bif\s+{n}\s+not\s+in\s+[\(\[\{{]", r):
            return M_("{nome} controllato su un elenco", nome=nome)
    return None


def _sql_identificatori_fissi(ctx: ProjectContext, f: Finding) -> str | None:
    righe = _file_lines(ctx, f)
    if not f.line or not 0 < f.line <= len(righe):
        return None
    testo = _istruzione(righe, f.line)
    nomi = sorted(set(_SQL_INTERPOLATI.findall(testo)))
    if not nomi:
        return None
    origini = [_nome_fisso(righe, f.line, n) for n in nomi]
    return unisci("; ", [o for o in origini if o]) if all(origini) else None


_XML_REGOLE = {"B313", "B314", "B317", "B318", "B319"}
_RETE_PY = re.compile(
    r"\b(?:flask|fastapi|django|starlette|aiohttp|tornado|bottle|uvicorn|socketserver|websockets?)\b"
    r"|\bhttp\.server\b|BaseHTTPRequestHandler|\brequest\.(?:args|form|json|data|files|values|query_params|GET|POST)\b"
    r"|\bsocket\.socket\b|\brequests\.(?:get|post|put|request)\b|\burlopen\s*\(|\bhttpx\b")


# Nome non definito: ruff F821, mypy name-defined, pyright reportUndefinedVariable.
_NOME_NON_DEFINITO = {("ruff", "F821"), ("mypy", "name-defined"), ("pyright", "reportUndefinedVariable")}
# Librerie che leggono le annotazioni quando il programma gira (modelli, parametri, controlli dei tipi): li' un nome
# non definito in un'annotazione fa fallire il programma anche tra virgolette.
_VALUTANO_ANNOTAZIONI = re.compile(
    r"^\s*(?:from|import)\s+(?:pydantic|fastapi|sqlmodel|typer|strawberry|beartype|typeguard|msgspec|cattrs|"
    r"dataclasses_json|marshmallow_dataclass)\b|\bget_type_hints\b|\bget_annotations\b", re.M)


def _annotazioni(nodo) -> list:
    """Le annotazioni di una funzione (argomenti e ritorno) o di un assegnamento annotato."""
    import ast
    if isinstance(nodo, (ast.FunctionDef, ast.AsyncFunctionDef)):
        a = nodo.args
        argomenti = [*a.posonlyargs, *a.args, *a.kwonlyargs, *(x for x in (a.vararg, a.kwarg) if x)]
        return [x.annotation for x in argomenti if x.annotation is not None] + ([nodo.returns] if nodo.returns else [])
    if isinstance(nodo, ast.AnnAssign):
        return [nodo.annotation]
    return []


def _nome_solo_in_annotazioni(testo: str, riga: int, nome: str) -> bool:
    """Sulla riga `riga` il nome compare solo in annotazioni che Python non valuta quando il programma gira: tra
    virgolette (`-> "Serie"`), o qualunque annotazione con `from __future__ import annotations`."""
    import ast
    try:
        albero = ast.parse(testo)
    except (SyntaxError, ValueError):
        return False
    rimandate = any(isinstance(n, ast.ImportFrom) and n.module == "__future__"
                    and any(a.name == "annotations" for a in n.names) for n in albero.body)
    dentro, trovato = _annotazioni_sulla_riga(albero, riga, nome, rimandate)
    if not trovato:
        return False
    usi = [n for n in ast.walk(albero) if isinstance(n, ast.Name) and n.id == nome and n.lineno <= riga
           <= (n.end_lineno or n.lineno)]
    return all(id(n) in dentro for n in usi)  # nessun uso vero sulla stessa riga


def _annotazioni_sulla_riga(albero, riga: int, nome: str, rimandate: bool) -> tuple[set[int], bool]:
    """Gli id dei nodi Name dentro le annotazioni non valutate che toccano la riga (rimandate da from __future__),
    e se il nome compare in una di quelle annotazioni, anche tra virgolette."""
    import ast
    dentro: set[int] = set()
    trovato = False
    for nodo in ast.walk(albero):
        for ann in _annotazioni(nodo):
            if not (ann.lineno <= riga <= (ann.end_lineno or ann.lineno)):
                continue
            for x in ast.walk(ann):
                if isinstance(x, ast.Name) and rimandate:
                    dentro.add(id(x))
                    trovato = trovato or x.id == nome
                elif isinstance(x, ast.Constant) and isinstance(x.value, str):
                    trovato = trovato or _nome_tra_virgolette(x.value, nome)
    return dentro, trovato


def _nome_tra_virgolette(testo: str, nome: str) -> bool:
    """Il nome compare nell'annotazione scritta come testo (`-> "Serie"`), se si legge come espressione."""
    import ast
    try:
        sotto = ast.parse(testo.strip(), mode="eval")
    except (SyntaxError, ValueError):
        return False
    return any(isinstance(y, ast.Name) and y.id == nome for y in ast.walk(sotto))


def _nome_in_annotazione(ctx: ProjectContext, f: Finding) -> str | None:
    """Il nome non definito, se compare solo in annotazioni non valutate e il file non usa librerie che le leggono."""
    m = re.search(r"`(\w+)`|\"(\w+)\"", f.message or "")
    if not m or not f.line:
        return None
    nome = m.group(1) or m.group(2)
    testo = "\n".join(_file_lines(ctx, f))
    if _VALUTANO_ANNOTAZIONI.search(testo) or not _nome_solo_in_annotazioni(testo, f.line, nome):
        return None
    return nome


def explain_python_patterns(findings: list[Finding], ctx: ProjectContext) -> None:
    rete: dict[str, bool] = {}
    for f in findings:
        if (f.status is Status.SUPPRESSED or not f.path or not f.path.endswith((".py", ".pyw"))
                or f.severity is Severity.INFO):
            continue
        rule, rid = _norm(f), f.rule_id.lower()
        if (f.tool, f.rule_id) in _NOME_NON_DEFINITO:
            _spiega_nome_non_definito(ctx, f)
        elif rule in _SQL_RULES or rid.endswith("formatted-sql-query"):
            origine = _sql_identificatori_fissi(ctx, f)
            if origine:
                f.downgrade(M_("i nomi messi nella query vengono da elenchi fissi ({origine}): chi sta fuori non li sceglie", origine=origine), steps=f.severity.rank)
        elif rule in _XML_REGOLE or rid.endswith(("use-defused-xml", "use-defused-xml-parse")):
            if f.severity.rank > Severity.LOW.rank:
                f.downgrade(M_("dal Python 3.7.1 ElementTree, minidom e sax non risolvono le entita' esterne (XXE) e con expat 2.4.1+ resistono al «billion laughs»; defusedxml serve solo con Python vecchi"),
                            steps=f.severity.rank - Severity.LOW.rank)
        elif rid.endswith("non-literal-import"):
            _spiega_import_del_pacchetto(ctx, f)
        elif rid in ("tcv-python-external-to-path", "external-to-path"):
            _spiega_percorso_dal_terminale(ctx, f, rete)


def _spiega_nome_non_definito(ctx: ProjectContext, f: Finding) -> None:
    if f.severity.rank > Severity.LOW.rank and (nome := _nome_in_annotazione(ctx, f)):
        f.downgrade(M_("{nome} compare solo in un'annotazione tra virgolette (o rimandata da from __future__ import annotations): Python non la valuta quando il programma gira, quindi non lo fa fallire; resta da sistemare per chi controlla i tipi", nome=nome),
                    steps=f.severity.rank - Severity.LOW.rank)


def _spiega_import_del_pacchetto(ctx: ProjectContext, f: Finding) -> None:
    righe = _file_lines(ctx, f)
    riga = righe[f.line - 1] if f.line and 0 < f.line <= len(righe) else ""
    if re.search(r"import_module\(\s*f?[\"'](?:\{__name__\}|\{__package__\}|[A-Za-z_][\w.]*)\.", riga):
        f.downgrade(M_("si importano solo moduli dentro il pacchetto stesso (prefisso fisso)"),
                    steps=f.severity.rank)


def _spiega_percorso_dal_terminale(ctx: ProjectContext, f: Finding, rete: dict[str, bool]) -> None:
    """Un percorso che viene dal terminale o dall'ambiente, in un file che non riceve niente dalla rete."""
    if f.path not in rete:
        rete[f.path] = bool(_RETE_PY.search("\n".join(_file_lines(ctx, f))))
    fonte = " ".join(str(s[2]) for s in (f.trace or [])[:1] if isinstance(s, (list, tuple)) and len(s) > 2).lower()
    da_rete = rete[f.path] or bool(fonte and not re.search(r"argv|argparse|environ|getenv|input\(", fonte))
    if not da_rete:
        f.downgrade(M_("i dati arrivano dal terminale o dall'ambiente, che sceglie chi lancia il programma; nel file non c'e' nessun ingresso dalla rete (server web, richieste, socket)"),
                    steps=f.severity.rank)


_COMPAT = re.compile(r"\.compatibility\.python(\d)(\d+)\.")


def _python_richiesto(ctx: ProjectContext) -> tuple[int, int] | None:
    """La versione minima di Python dichiarata dal progetto (pyproject, setup.cfg, setup.py, .python-version)."""
    fonti = [("pyproject.toml", r"requires-python\s*=\s*[\"']\s*>=?\s*(\d+)\.(\d+)"),
             ("setup.cfg", r"python_requires\s*=\s*>=?\s*(\d+)\.(\d+)"),
             ("setup.py", r"python_requires\s*=\s*[\"']>=?\s*(\d+)\.(\d+)"),
             (".python-version", r"^\s*(\d+)\.(\d+)"), ("runtime.txt", r"python-(\d+)\.(\d+)")]
    for nome, schema in fonti:
        try:
            m = re.search(schema, (ctx.root / nome).read_text(encoding="utf-8", errors="replace"), re.M)
        except OSError:
            continue
        if m:
            return int(m.group(1)), int(m.group(2))
    return None


def explain_python_compatibility(findings: list[Finding], ctx: ProjectContext) -> None:
    """Le regole «compatibility.python36/37» dicono che una funzione non c'e' in un Python vecchio: contano solo se
    il progetto deve girare su quel Python. Con una versione minima piu' recente si sopprimono, senza scendono a
    info (Python 3.7 non e' piu' mantenuto dal 2023)."""
    richiesto = None
    for f in findings:
        m = _COMPAT.search(f.rule_id) if f.status is not Status.SUPPRESSED else None
        if not m:
            continue
        vecchio = (int(m.group(1)), int(m.group(2)))
        richiesto = richiesto or _python_richiesto(ctx) or (0, 0)
        if richiesto > vecchio:
            f.suppress(M_("il progetto richiede Python {richiesto} o piu', la regola riguarda Python {vecchio}",
                          richiesto=f"{richiesto[0]}.{richiesto[1]}", vecchio=f"{vecchio[0]}.{vecchio[1]}"))
        elif f.severity is not Severity.INFO:
            f.downgrade(M_("riguarda solo Python {vecchio}, non piu' mantenuto; il progetto non dichiara la versione minima "
                           "(requires-python)", vecchio=f"{vecchio[0]}.{vecchio[1]}"), steps=f.severity.rank)


_NOMI_IMPORT = {"pyyaml": "yaml", "beautifulsoup4": "bs4", "pillow": "PIL", "scikit-learn": "sklearn",
                "python-dateutil": "dateutil", "opencv-python": "cv2", "opencv-python-headless": "cv2",
                "pyjwt": "jwt", "python-dotenv": "dotenv", "pymupdf": "fitz", "pycryptodome": "Crypto",
                "pywin32": "win32api", "metatrader5": "MetaTrader5", "python-binance": "binance",
                "websocket-client": "websocket", "protobuf": "google.protobuf", "attrs": "attr",
                "typing-extensions": "typing_extensions", "msgpack-python": "msgpack", "ta-lib": "talib"}


def _importato(ctx: ProjectContext, pacchetto: str, ecosistema: str, cache: dict) -> bool:
    """Il pacchetto e' importato da qualche file del progetto? (Python: import/from; JS: require/import)."""
    chiave = (ecosistema, pacchetto)
    if chiave in cache:
        return cache[chiave]
    if ecosistema == "pypi":
        modulo = _NOMI_IMPORT.get(pacchetto.lower(), pacchetto.lower().replace("-", "_"))
        schema = re.compile(rf"^\s*(?:from|import)\s+{re.escape(modulo)}\b", re.M | re.I)
        estensioni: tuple[str, ...] = (".py", ".pyw")
    else:
        schema = re.compile(rf"""(?:require\(|from\s+|import\(|import\s+)\s*['"`]{re.escape(pacchetto)}(?:/[^'"`]*)?['"`]""")
        estensioni = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte")
    trovato = False
    for rel in ctx.files:
        if rel.lower().endswith(estensioni):
            try:
                if schema.search((ctx.root / rel).read_text(encoding="utf-8", errors="replace")):
                    trovato = True
                    break
            except OSError:
                continue
    cache[chiave] = trovato
    return trovato


def explain_dependency_scope(findings: list[Finding], ctx: ProjectContext) -> None:
    """Dipendenze vulnerabili che non finiscono nel programma (solo sviluppo) o che il codice non importa mai:
    scendono di un gradino con il perche'. La vulnerabilita' resta da sistemare, ma pesa meno."""
    from tcv.catene import catena, solo_sviluppo
    cache: dict = {}
    for f in findings:
        if f.category is not Category.DEPENDENCY or not (f.package and f.version and f.path) or f.severity is Severity.INFO:
            continue
        lock = ctx.root / f.path
        if solo_sviluppo(lock, f.package, f.version):
            blocco = solo_blocco(f)
            if blocco:  # chi lo sfrutta blocca o rallenta solo gli strumenti di chi sviluppa
                f.downgrade(M_("serve solo allo sviluppo e il difetto e' di tipo blocco o rallentamento ({blocco}): al massimo si ferma uno strumento sul computer di chi sviluppa", blocco=blocco),
                            steps=f.severity.rank)
            else:
                f.downgrade(M_("serve solo allo sviluppo (devDependencies): non finisce nel programma che si distribuisce"))
            continue
        nome = f.path.rsplit("/", 1)[-1]
        if nome in ("package-lock.json", "pnpm-lock.yaml", "npm-shrinkwrap.json"):
            via = catena(lock, f.package, f.version)
            ecosistema, diretta = "npm", via is not None and len(via) == 1
        elif nome.startswith("requirements") or nome == "pyproject.toml":
            ecosistema, diretta = "pypi", True
        else:
            continue
        if diretta and not _importato(ctx, f.package, ecosistema, cache):
            f.downgrade(M_("dichiarata come dipendenza ma mai importata nel codice: la parte vulnerabile e' difficile da raggiungere (resta da aggiornare)"))


def explain_exposure(findings: list[Finding], cfg: Config) -> None:
    """[contesto] esposto = "locale": gli avvisi delle dipendenze attaccabili solo dalla rete (CVSS AV:N) scendono
    di un gradino, perche' il programma non risponde alla rete."""
    if cfg.esposto != "locale":
        return
    for f in findings:
        if (f.category is Category.DEPENDENCY and f.cvss and "/AV:N" in f.cvss
                and f.severity.rank > Severity.LOW.rank):
            f.downgrade(M_('il programma gira solo in locale ([contesto] esposto = "locale" in .tcv.toml) e l\'avviso richiede un attacco dalla rete (CVSS AV:N)'))


def explain_dependency_chain(findings: list[Finding], ctx: ProjectContext) -> None:
    """Per le dipendenze vulnerabili: da quale dipendenza diretta arrivano (si aggiorna quella)."""
    from tcv.catene import catena, spiega_catena

    for f in findings:
        if f.category is not Category.DEPENDENCY or not (f.package and f.version and f.path):
            continue
        c = catena(ctx.root / f.path, f.package, f.version)
        if c:
            f.notes.append(tr("Catena: {catena}", catena=spiega_catena(c)))  # spiega_catena: nella lingua in uso


def triage(findings: list[Finding], ctx: ProjectContext, cfg: Config) -> list[Finding]:
    apply_config_suppressions(findings, cfg, ctx.root)
    if not cfg.untrusted:  # gli osv-scanner.toml del progetto non fidato non accettano rischi al posto suo
        apply_osv_ignored(findings, ctx)
    mark_tests(findings, ctx)
    suppress_asserts_in_tests(findings, ctx)
    suppress_framework_mismatch(findings, ctx)
    review_weak_hashes(findings, ctx)
    explain_known_patterns(findings, ctx)
    soften_mypy_without_config(findings, ctx)
    explain_public_keys(findings, ctx)
    explain_local_js(findings, ctx)
    explain_child_process_without_shell(findings, ctx)
    explain_generated(findings, ctx)
    explain_python_patterns(findings, ctx)
    from tcv.prove.risultati import explain_guarded
    explain_guarded(findings, ctx)
    explain_dependency_scope(findings, ctx)
    explain_exposure(findings, cfg)
    explain_dependency_chain(findings, ctx)
    explain_python_compatibility(findings, ctx)
    downgrade_in_tests(findings, ctx)
    from tcv.precisione import segna_codice_morto, segna_esposizione
    segna_codice_morto(findings, ctx)
    segna_esposizione(findings, ctx)
    return findings
