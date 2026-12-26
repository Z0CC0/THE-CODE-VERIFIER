"""Built-in Supabase / PostgreSQL checks on the files of the project.

The rules come from SupabaseCheck (the live assessment module of CodeGuard),
rewritten to work offline on what is in the repository: the SQL migrations,
`supabase/config.toml` and the code that ends up in the browser. Nothing is
contacted. A finding is a configuration the project *writes*; the live
database may differ (changes made from the dashboard are not in the files).

Rule ids keep SupabaseCheck's numbering (SB-DB-001...), so the same problem
has the same name in both tools.
"""

from __future__ import annotations

import base64
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr, tr_n
from tcv.letture import righe

MAX_BYTES = 2_000_000
API_ROLES = {"anon", "public", "authenticated"}
EXPOSED_SCHEMAS = {"public"}
_FRONTEND_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".html", ".htm"}
_SERVER_PARTS = {"server", "api", "backend", "functions", "supabase", "scripts", "lambda", "workers",
                 "tests", "test", "__tests__", "migrations"}
_SECRET_FILES_EXT = _FRONTEND_EXT | {".env", ".json", ".py", ".toml", ".yml", ".yaml", ".txt", ".md"}

_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{20,}")
_SB_SECRET = re.compile(r"\b(sb_secret_[A-Za-z0-9_-]{20,})")
_SB_PAT = re.compile(r"\b(sbp_[0-9a-f]{40})\b")
_PUBLIC_ENV = re.compile(r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY)_\w*"
                         r"(?:SERVICE_ROLE|SERVICE_KEY|SECRET_KEY)\w*)")


def _finding(rule, msg, sev, path, line=None, cat=Category.SECURITY, cwe=None, conf="medium"):
    return Finding(tool="supabase", rule_id=rule, message=msg, severity=sev, category=cat,
                   path=path, line=line, cwe=cwe or [], confidence=conf)


# ------------------------------------------------------------------ SQL text
def mask_sql(text: str) -> str:
    """Same length as `text`, with comments, strings and $$ bodies blanked
    (newlines kept), so that keywords and ';' are found only in real SQL."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if text.startswith("--", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif c == "'":
            j = i + 1
            while j < n:
                if text[j] == "'" and text.startswith("''", j):
                    j += 2
                    continue
                if text[j] == "'":
                    break
                j += 1
            blank(i + 1, j)
            i = j + 1
        elif c == "$":
            m = re.match(r"\$([A-Za-z_]\w*)?\$", text[i:])
            if not m:
                i += 1
                continue
            tag = m.group(0)
            j = text.find(tag, i + len(tag))
            j = n if j < 0 else j
            blank(i + len(tag), j)
            i = j + len(tag)
        else:
            i += 1
    return "".join(out)


@dataclass
class Statement:
    sql: str       # original text
    masked: str    # same span with strings/comments/bodies blanked
    line: int


def statements(text: str) -> list[Statement]:
    masked = mask_sql(text)
    out: list[Statement] = []
    start = 0
    for m in re.finditer(";", masked):
        _add(out, text, masked, start, m.start())
        start = m.end()
    _add(out, text, masked, start, len(text))
    return out


def _add(out, text, masked, a, b):
    chunk = masked[a:b]
    stripped = chunk.lstrip()
    if not stripped.strip():
        return
    lead = len(chunk) - len(stripped)
    a += lead
    out.append(Statement(text[a:b], masked[a:b], text.count("\n", 0, a) + 1))


def _name(raw: str) -> tuple[str, str]:
    parts = [p.strip('"').lower() for p in raw.strip().split(".")]
    return (parts[0], parts[1]) if len(parts) > 1 else ("public", parts[0])


def _parens(st: Statement, keyword: str) -> str | None:
    """Content of `<keyword> ( ... )` with balanced parentheses, from the original text."""
    m = re.search(rf"\b{keyword}\s*\(", st.masked, re.I)
    if not m:
        return None
    depth, i = 1, m.end()
    while i < len(st.masked) and depth:
        if st.masked[i] == "(":
            depth += 1
        elif st.masked[i] == ")":
            depth -= 1
        i += 1
    return st.sql[m.end():i - 1]


def _is_true(expr: str | None) -> bool:
    if expr is None:
        return False
    e = re.sub(r"[\s()]", "", expr).lower()
    return e in ("true", "1=1", "'t'", "true::boolean", "'true'::boolean", "'true'")


def _solo_login(expr: str | None) -> bool:
    """La condizione guarda solo che l'utente abbia fatto login, non quali righe sono sue:
    `auth.role() = 'authenticated'`, `auth.uid() is not null`, `auth.jwt() is not null`."""
    if expr is None:
        return False
    e = re.sub(r"[\s()]", "", expr).lower().replace('"', "")
    e = re.sub(r"\bselect", "", e)
    return e in ("auth.role='authenticated'", "'authenticated'=auth.role", "auth.uidisnotnull", "auth.jwtisnotnull",
                 "auth.role<>'anon'", "auth.role!='anon'", "notauth.uidisnull")


# ------------------------------------------------------------------ the rules
@dataclass
class _Table:
    path: str
    line: int
    rls: bool = False
    rls_off_at: tuple[str, int] | None = None


@dataclass
class SqlState:
    tables: dict[tuple[str, str], _Table] = field(default_factory=dict)
    definer: dict[str, tuple[str, int]] = field(default_factory=dict)  # public SECURITY DEFINER functions
    revoked: set[str] = field(default_factory=set)
    policies: dict[tuple, str] = field(default_factory=dict)  # (tabella, nome) -> testo dopo ON, per ALTER POLICY


_RE = {k: re.compile(v, re.I | re.S) for k, v in {
    "create_table": r"^\s*create\s+(?:(?:global\s+|local\s+)?(?:temporary|temp|unlogged)\s+)?table\s+"
                    r"(?:if\s+not\s+exists\s+)?([\w.\"]+)",
    "rls": r"^\s*alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w.\"]+)\s+(enable|disable|force|no\s+force)"
           r"\s+row\s+level\s+security",
    "drop_table": r"^\s*drop\s+table\s+(?:if\s+exists\s+)?([\w.\",\s]+?)(?:\s+cascade|\s+restrict)?\s*$",
    "policy": r"^\s*create\s+policy\s+(\"[^\"]+\"|\S+)\s+on\s+([\w.\"]+)(.*)$",
    "alter_policy": r"^\s*alter\s+policy\s+(\"[^\"]+\"|\S+)\s+on\s+([\w.\"]+)(?!\s+rename\b)(.*)$",
    "function": r"^\s*create\s+(?:or\s+replace\s+)?function\s+([\w.\"]+)\s*\(",
    "view": r"^\s*create\s+(?:or\s+replace\s+)?(?:materialized\s+)?view\s+([\w.\"]+)(.*?)\bas\b",
    "default_acl": r"^\s*alter\s+default\s+privileges\b.*\bgrant\b.*\bto\s+([\w\s,\"]+)",
    "role": r"^\s*(?:create|alter)\s+role\s+(\"[^\"]+\"|\w+)\b.*\b(superuser|bypassrls)\b",
    "revoke_fn": r"^\s*revoke\s+(?:all|execute)\b.*\bon\s+(?:function|all\s+functions\s+in\s+schema)\s+"
                 r"([\w.\"]+)",
    "bucket": r"^\s*insert\s+into\s+storage\.buckets\s*\(([^)]*)\)\s*values\s*(.*)$",
}.items()}


def _roles(rest: str) -> set[str]:
    m = re.search(r"\bto\s+(.+?)(?=\busing\b|\bwith\s+check\b|$)", rest, re.I | re.S)
    if not m:
        return {"public"}
    return {r.strip().strip('"').lower() for r in m.group(1).split(",") if r.strip()}


def check_sql(rel: str, text: str, state: SqlState) -> list[Finding]:
    out: list[Finding] = []
    for st in statements(text):
        for chiave, gestisci in _ISTRUZIONI:
            m = _RE[chiave].match(st.masked)
            if m and gestisci(rel, st, m, state, out):
                break
    return out


# Ogni gestore riceve l'istruzione riconosciuta dalla sua espressione in _RE e risponde True se l'ha trattata;
# False lascia provare le espressioni che seguono.
def _crea_tabella(rel, st, m, state: SqlState, out) -> bool:
    state.tables[_name(m.group(1))] = _Table(rel, st.line)
    return True


def _rls(rel, st, m, state: SqlState, out) -> bool:
    t = state.tables.setdefault(_name(m.group(1)), _Table(rel, st.line))
    action = m.group(2).lower()
    if action in ("enable", "force"):
        t.rls, t.rls_off_at = True, None
    elif action == "disable":
        t.rls, t.rls_off_at = False, (rel, st.line)
    return True


def _togli_tabelle(rel, st, m, state: SqlState, out) -> bool:
    for raw in m.group(1).split(","):
        state.tables.pop(_name(raw), None)
    return True


def _crea_policy(rel, st, m, state: SqlState, out) -> bool:
    state.policies[(_name(m.group(2)), m.group(1).strip('"'))] = m.group(3)
    out += _check_policy(rel, st, m.group(1).strip('"'), _name(m.group(2)), m.group(3))
    return True


def _cambia_policy(rel, st, m, state: SqlState, out) -> bool:
    # ALTER POLICY cambia ruoli o condizioni: comando e ruoli mancanti restano quelli della CREATE POLICY
    prima = state.policies.get((_name(m.group(2)), m.group(1).strip('"')), "")
    cmd = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", prima, re.I)
    ruoli = "" if re.search(r"\bto\b", m.group(3), re.I) else (
        re.search(r"\bto\s+.+?(?=\busing\b|\bwith\s+check\b|$)", prima, re.I | re.S) or [""])[0]
    resto = f" {cmd.group(0) if cmd else ''} {ruoli} {m.group(3)}"
    out += _check_policy(rel, st, m.group(1).strip('"'), _name(m.group(2)), resto)
    return True


def _funzione(rel, st, m, state: SqlState, out) -> bool:
    out += _check_function(rel, st, _name(m.group(1)), state)
    return True


def _vista(rel, st, m, state: SqlState, out) -> bool:
    out += _check_view(rel, st, _name(m.group(1)), m.group(2))
    return True


def _privilegi_predefiniti(rel, st, m, state: SqlState, out) -> bool:
    if "anon" not in {r.strip().strip('"').lower() for r in m.group(1).split(",")}:
        return False
    out.append(_finding(
        "SB-DB-008", M_("Privilegi predefiniti concessi ad anon: ogni nuova tabella o funzione sara' "
        "accessibile senza login finche' RLS non la protegge"), Severity.LOW, rel, st.line, cwe=["CWE-276"]))
    return True


def _ruolo(rel, st, m, state: SqlState, out) -> bool:
    out.append(_finding(
        "SB-DB-009", M_("Il ruolo {ruolo} riceve {privilegio}: scavalca RLS su tutte le tabelle", ruolo=m.group(1),
                        privilegio=m.group(2).upper()),
        Severity.MEDIUM, rel, st.line, cwe=["CWE-269"]))
    return True


def _revoca(rel, st, m, state: SqlState, out) -> bool:
    if not re.search(r"\bfrom\b[^;]*\b(anon|public|authenticated)\b", st.masked, re.I):
        return False
    state.revoked.add(_name(m.group(1))[1])
    return True


def _bucket(rel, st, m, state: SqlState, out) -> bool:
    out += _check_bucket(rel, st, m)
    return True


_ISTRUZIONI = (("create_table", _crea_tabella), ("rls", _rls), ("drop_table", _togli_tabelle),
               ("policy", _crea_policy), ("alter_policy", _cambia_policy), ("function", _funzione),
               ("view", _vista), ("default_acl", _privilegi_predefiniti), ("role", _ruolo),
               ("revoke_fn", _revoca), ("bucket", _bucket))


@dataclass
class _Policy:
    """Una CREATE (o ALTER) POLICY letta: per quale comando, per chi e con quali condizioni."""
    rel: str
    line: int
    name: str
    table: tuple[str, str]
    cmd: str
    public: bool
    restrictive: bool
    using: str | None
    check: str | None


def _check_policy(rel, st, name, table, rest) -> list[Finding]:
    cmd_m = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", rest, re.I)
    restrictive = re.search(r"\bas\s+restrictive\b", rest, re.I) is not None
    roles = _roles(rest)
    p = _Policy(rel, st.line, name, table, cmd_m.group(1).lower() if cmd_m else "all",
                bool(roles & {"anon", "public"}), restrictive, _parens(st, "using"), _parens(st, r"with\s+check"))
    if table == ("storage", "objects"):
        return _policy_storage(p)
    if restrictive or not (roles & API_ROLES):
        return []
    return _policy_tabella(p)


def _policy_storage(p: _Policy) -> list[Finding]:
    out = []
    expr = (p.check or p.using or "") if p.cmd in ("insert", "update", "all") else (p.using or "")
    if p.cmd != "select" and p.public and not p.restrictive and ("bucket_id" not in expr.lower() or _is_true(expr)):
        out.append(_finding(
            "SB-STO-003", M_("La policy \"{nome}\" su storage.objects permette a chi non ha fatto login di "
            "caricare, sostituire o cancellare file ({cmd})", nome=p.name, cmd=p.cmd), Severity.HIGH, p.rel, p.line, cwe=["CWE-284"]))
    if p.cmd in ("select", "all") and not p.restrictive and "bucket_id" not in (p.using or "").lower():
        out.append(_finding(
            "SB-STO-004", M_("La policy \"{nome}\" su storage.objects non indica bucket_id: vale per tutti i "
            "bucket, anche quelli creati dopo", nome=p.name), Severity.MEDIUM if p.public else Severity.LOW,
            p.rel, p.line, cwe=["CWE-284"]))
    return out


def _policy_tabella(p: _Policy) -> list[Finding]:
    out = []
    lettura = p.cmd in ("select", "delete")
    always = _is_true(p.using) if lettura else (_is_true(p.check) or _is_true(p.using))
    login = _solo_login(p.using) if lettura else (_solo_login(p.check) or (p.check is None and _solo_login(p.using)))
    tabella = f"{p.table[0]}.{p.table[1]}"
    if login and not always and p.cmd in ("update", "delete", "all"):
        out.append(_finding(
            "SB-DB-003", M_("La policy \"{nome}\" su {tabella} controlla solo che l'utente abbia fatto login "
            "({cmd}): qualsiasi utente registrato puo' farlo anche sulle righe degli altri. Confrontare la riga con "
            "auth.uid() (per esempio owner = auth.uid())", nome=p.name, tabella=tabella, cmd=p.cmd), Severity.MEDIUM, p.rel, p.line, cwe=["CWE-639", "CWE-284"]))
    if always:
        out.append(_policy_sempre_vera(p, tabella))
    meta = (p.using or "") + " " + (p.check or "")
    if re.search(r"user_metadata|raw_user_meta_data", meta, re.I):
        out.append(_finding(
            "SB-DB-004", M_("La policy \"{nome}\" su {tabella} si fida di user_metadata, che ogni "
            "utente puo' modificare da se': usare app_metadata o una tabella dei ruoli", nome=p.name,
            tabella=tabella), Severity.HIGH,
            p.rel, p.line, cwe=["CWE-639"], conf="high"))
    return out


def _policy_sempre_vera(p: _Policy, tabella: str) -> Finding:
    who = M_("chiunque, anche senza login") if p.public else M_("qualsiasi utente registrato")
    write = p.cmd in ("insert", "update", "delete", "all")
    sev = Severity.HIGH if p.public else (Severity.MEDIUM if write else Severity.LOW)
    return _finding(
        "SB-DB-003", M_("La policy \"{nome}\" su {tabella} e' sempre vera ({cmd}): {chi} "
        "puo' farlo su tutte le righe. Limitarla con auth.uid()", nome=p.name, tabella=tabella, cmd=p.cmd,
                        chi=who), sev, p.rel, p.line, cwe=["CWE-284"],
        conf="high")


def _check_function(rel, st, name, state: SqlState) -> list[Finding]:
    if not re.search(r"\bsecurity\s+definer\b", st.masked, re.I):
        return []
    out = []
    full = f"{name[0]}.{name[1]}"
    if not re.search(r"\bset\s+search_path\b", st.masked, re.I):
        out.append(_finding(
            "SB-DB-006", M_("La funzione SECURITY DEFINER {funzione} non fissa search_path: chi puo' creare "
            "oggetti in uno schema del percorso puo' farle eseguire il proprio codice con i privilegi del "
            "proprietario. Aggiungere SET search_path = ''", funzione=full), Severity.MEDIUM, rel, st.line, cwe=["CWE-426"]))
    if name[0] in EXPOSED_SCHEMAS:
        state.definer[name[1]] = (rel, st.line)
    return out


def _check_view(rel, st, name, options) -> list[Finding]:
    if name[0] not in EXPOSED_SCHEMAS:
        return []
    out = []
    invoker = re.search(r"security_invoker\s*=?\s*(true|on|1|yes)", options, re.I)
    if re.search(r"\bauth\s*\.\s*users\b", st.masked, re.I):
        out.append(_finding(
            "SB-DB-010", M_("La vista {vista} legge auth.users ed e' nello schema esposto dalle API: "
            "email e dati degli utenti possono diventare leggibili", vista=f"{name[0]}.{name[1]}"), Severity.HIGH, rel, st.line,
            cwe=["CWE-200"], conf="high"))
    if not invoker:
        out.append(_finding(
            "SB-DB-007", M_("La vista {vista} gira con i permessi del proprietario e scavalca RLS "
            "delle tabelle che legge: aggiungere WITH (security_invoker = true)", vista=f"{name[0]}.{name[1]}"),
            Severity.MEDIUM, rel, st.line,
            cwe=["CWE-863"]))
    return out


def _split_top(text: str) -> list[str]:
    parts, depth, cur = [], 0, ""
    for ch in text:
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                parts.append(cur)
                cur = ""
                continue
        if depth >= 1:
            cur += ch
    return parts


def _check_bucket(rel, st, m) -> list[Finding]:
    cols = [c.strip().strip('"').lower() for c in m.group(1).split(",")]
    if "public" not in cols:
        return []
    idx = cols.index("public")
    vals_start = st.masked.lower().find("values")
    out = []
    for group in _split_top(st.sql[vals_start + 6:]):
        values = [v.strip() for v in group.split(",")]
        if idx < len(values) and values[idx].lower() in ("true", "'true'", "'t'"):
            bucket = values[cols.index("id")] if "id" in cols and cols.index("id") < len(values) else "?"
            out.append(_finding(
                "SB-STO-001", M_("Bucket pubblico {bucket}: chi conosce o indovina il percorso puo' scaricare i "
                "file senza login. Usare un bucket privato e URL firmati se i file non sono pubblici", bucket=bucket),
                Severity.LOW, rel, st.line, cwe=["CWE-552"]))
    return out


def finish_sql(state: SqlState) -> list[Finding]:
    out = []
    for (schema, table), t in state.tables.items():
        if schema not in EXPOSED_SCHEMAS or t.rls:
            continue
        where, line = t.rls_off_at or (t.path, t.line)
        msg = (M_("Tabella {tabella} RLS disattivata: le API di Supabase la espongono e chiunque abbia la chiave "
                  "pubblica (anon) puo' leggerla e modificarla. Aggiungere ALTER TABLE ... ENABLE ROW LEVEL SECURITY "
                  "e le policy", tabella=f"{schema}.{table}") if t.rls_off_at else
               M_("Tabella {tabella} senza RLS: le API di Supabase la espongono e chiunque abbia la chiave pubblica "
                  "(anon) puo' leggerla e modificarla. Aggiungere ALTER TABLE ... ENABLE ROW LEVEL SECURITY e le "
                  "policy", tabella=f"{schema}.{table}"))
        out.append(_finding(
            "SB-DB-001", msg, Severity.HIGH, where, line, cwe=["CWE-284"], conf="high"))
    for fn, (path, line) in state.definer.items():
        if fn in state.revoked:
            continue
        out.append(_finding(
            "SB-DB-005", M_("La funzione SECURITY DEFINER public.{funzione} si puo' chiamare dalle API "
            "(/rest/v1/rpc) e ignora RLS: deve controllare da se' chi la chiama, oppure REVOKE EXECUTE ... FROM anon, "
            "authenticated", funzione=fn), Severity.MEDIUM, path, line, cwe=["CWE-285"]))
    return out


# ------------------------------------------------------------ config.toml
def check_config(rel: str, text: str) -> list[Finding]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    out = []
    auth = data.get("auth") or {}
    lines = righe(text)

    def line_of(key: str) -> int | None:
        return next((i for i, ln in enumerate(lines, 1) if re.match(rf"\s*{key}\s*=", ln)), None)

    expiry = auth.get("jwt_expiry")
    if isinstance(expiry, int) and expiry > 7 * 86400:
        out.append(_finding("SB-AUTH-005", M_("Token di accesso validi {giorni} giorni: un token rubato "
                            "resta utile a lungo (consigliato: 1 ora)", giorni=expiry // 86400), Severity.LOW, rel, line_of("jwt_expiry"),
                            cwe=["CWE-613"]))
    if auth.get("enable_refresh_token_rotation") is False:
        out.append(_finding("SB-AUTH-006", M_("Rotazione dei refresh token disattivata: un token rubato si puo' "
                            "riusare senza limiti"), Severity.LOW, rel, line_of("enable_refresh_token_rotation"),
                            cwe=["CWE-613"]))
    for url in auth.get("additional_redirect_urls") or []:
        if "*" in str(url) and not re.search(r"//(localhost|127\.0\.0\.1)", str(url)):
            out.append(_finding("SB-AUTH-004", M_("Indirizzo di ritorno con * dopo il login ({url}): un sito "
                                "che corrisponde al modello puo' ricevere i token", url=url), Severity.MEDIUM, rel,
                                line_of("additional_redirect_urls"), cwe=["CWE-601"]))
    for fname, fcfg in (data.get("functions") or {}).items():
        if isinstance(fcfg, dict) and fcfg.get("verify_jwt") is False:
            out.append(_finding("SB-EDGE-001", M_("La Edge Function {funzione} accetta chiamate senza JWT: deve "
                                "verificare da se' chi la chiama (va bene per i webhook firmati)", funzione=fname),
                                Severity.LOW,
                                rel, line_of("verify_jwt"), cwe=["CWE-306"]))
    return out


# ------------------------------------------------------------------- keys
def _jwt_role(payload_b64: str) -> str | None:
    try:
        raw = base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4))
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return data.get("role") if isinstance(data, dict) else None


def is_frontend(rel: str) -> bool:
    p = PurePosixPath(rel)
    if p.suffix.lower() not in _FRONTEND_EXT:
        return False
    if any(part.lower() in _SERVER_PARTS for part in p.parts[:-1]):
        return False
    return not re.search(r"(\.server\.|\.config\.|server\.[jt]s$|route\.[jt]s$)", p.name)


def check_keys(rel: str, text: str) -> list[Finding]:
    out = []
    front = is_frontend(rel)
    env = PurePosixPath(rel).name.startswith(".env")
    for n, line in enumerate(righe(text), 1):
        if len(line) > 5000:
            continue
        for m in _JWT.finditer(line):
            if _jwt_role(m.group(1)) == "service_role":
                out.append(_key_finding("SB-KEY-001", M_("chiave service_role di Supabase"), rel, n, front))
        if _SB_SECRET.search(line):
            out.append(_key_finding("SB-KEY-001", M_("chiave segreta di Supabase (sb_secret_)"), rel, n, front))
        if _SB_PAT.search(line):
            out.append(_key_finding("SB-KEY-003", M_("token di accesso all'account Supabase (sbp_)"), rel, n,
                                    front))
        pub = _PUBLIC_ENV.search(line)
        if pub and (front or env):
            out.append(_finding(
                "SB-KEY-002", M_("La variabile {variabile} ha un prefisso che la inserisce nel codice mandato al "
                "browser, ma il nome indica una chiave segreta: chi apre il sito la legge e scavalca RLS",
                                 variabile=pub.group(1)),
                Severity.CRITICAL, rel, n, cat=Category.SECRET, cwe=["CWE-200"], conf="high"))
    return out


_ENV_SERVIZIO = re.compile(r"\b(?:process\.env|import\.meta\.env|Deno\.env\.get\(\s*['\"])\.?\[?['\"]?"
                           r"((?!(?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY)_)\w*"
                           r"(?:SERVICE_ROLE|SERVICE_KEY|SUPABASE_SECRET)\w*)")
_ADMIN = re.compile(r"\.auth\.admin\.\w+\s*\(")
_SSR = {"next", "nuxt", "@sveltejs/kit", "astro", "@remix-run/react", "@remix-run/node", "solid-start",
        "@solidjs/start", "@analogjs/platform", "gatsby", "@builder.io/qwik-city", "@tanstack/start"}
_SPA = {"vite", "react-scripts", "@vue/cli-service", "parcel", "@angular/core", "webpack", "expo", "react-native"}


def _usa_client(text: str) -> bool:
    return bool(re.match(r"\s*(?:/\*[\s\S]*?\*/\s*|//[^\n]*\n\s*)*['\"]use client['\"]", text))


def check_browser(rel: str, text: str, spa: bool) -> list[Finding]:
    """Una variabile della chiave service_role, o le funzioni admin che la richiedono, nel codice che va nel browser:
    un file con "use client", o il codice di un'app solo-browser (Vite, React, Vue) fuori dalle cartelle del server."""
    if not (_usa_client(text) or (spa and is_frontend(rel))):
        return []
    out = []
    for n, line in enumerate(righe(text), 1):
        m = _ENV_SERVIZIO.search(line)
        if m:
            out.append(_finding(
                "SB-KEY-004", M_("Il codice che va nel browser usa {variabile}: o la variabile e' vuota (e il "
                "client admin non funziona) o il bundler la inserisce nella pagina e chiunque la legge e scavalca RLS. "
                "Le operazioni con la chiave service_role vanno sul server (API route, Edge Function)",
                                 variabile=m.group(1)), Severity.HIGH,
                rel, n, cat=Category.SECRET, cwe=["CWE-200", "CWE-602"], conf="medium"))
        elif _ADMIN.search(line):
            out.append(_finding(
                "SB-KEY-004", M_("Il codice che va nel browser chiama supabase.auth.admin, che funziona solo con la "
                "chiave service_role: quella chiave sta nella pagina, o la chiamata fallisce. Spostarla sul server"),
                Severity.HIGH, rel, n, cwe=["CWE-602"], conf="medium"))
    return out


def check_build_config(rel: str, text: str) -> list[Finding]:
    """next.config / vite.config che mettono nel bundle una variabile della chiave service_role."""
    name = PurePosixPath(rel).name
    out = []
    if name.startswith("next.config."):
        blocco = re.search(r"\benv\s*:\s*\{([^}]*)\}", text)
        if blocco and re.search(r"SERVICE_ROLE|SERVICE_KEY|SUPABASE_SECRET", blocco.group(1)):
            out.append(_finding(
                "SB-KEY-005", M_("next.config mette nel campo env una variabile della chiave service_role: Next la "
                "scrive dentro il JavaScript mandato al browser, dove chiunque la legge e scavalca RLS"),
                Severity.CRITICAL, rel, text.count("\n", 0, blocco.start()) + 1, cat=Category.SECRET,
                cwe=["CWE-200"], conf="high"))
    elif name.startswith("vite.config."):
        blocco = re.search(r"\bdefine\s*:\s*\{([^}]*)\}", text)
        if blocco and re.search(r"SERVICE_ROLE|SERVICE_KEY|SUPABASE_SECRET", blocco.group(1)):
            out.append(_finding(
                "SB-KEY-005", M_("vite.config inserisce con define una variabile della chiave service_role nel "
                "codice del browser: chiunque apra il sito la legge e scavalca RLS"), Severity.CRITICAL, rel,
                text.count("\n", 0, blocco.start()) + 1, cat=Category.SECRET, cwe=["CWE-200"], conf="high"))
        prefisso = re.search(r"\benvPrefix\s*:\s*(\[[^\]]*\]|['\"][^'\"]*['\"])", text)
        if prefisso and re.search(r"['\"](?:SUPABASE_?|)['\"]", prefisso.group(1)):
            out.append(_finding(
                "SB-KEY-005", M_("vite.config con envPrefix {prefisso}: tutte le variabili che iniziano cosi', "
                "compresa SUPABASE_SERVICE_ROLE_KEY se c'e', finiscono nel codice del browser",
                                 prefisso=prefisso.group(1)), Severity.HIGH, rel,
                text.count("\n", 0, prefisso.start()) + 1, cat=Category.SECRET, cwe=["CWE-200"], conf="medium"))
    return out


def _key_finding(rule, label, rel, line, front) -> Finding:
    if front:
        return _finding(rule, M_("{chiave} nel codice che arriva al browser: chiunque apra il sito puo' leggere, "
                        "modificare e cancellare tutti i dati. Sostituirla subito e tenerla solo sul server",
                                 chiave=label),
                        Severity.CRITICAL, rel, line, cat=Category.SECRET, cwe=["CWE-798"], conf="high")
    return _finding(rule, M_("{chiave} scritta nel file: scavalca RLS. Spostarla in una variabile d'ambiente del "
                    "server e sostituirla", chiave=label), Severity.HIGH, rel, line, cat=Category.SECRET, cwe=["CWE-798"],
                    conf="high")


# ------------------------------------------------------------------- tool
class Supabase(Tool):
    name = "supabase"
    description = (N_("Interno: Supabase/PostgreSQL dai file del progetto (RLS, policy, funzioni SECURITY DEFINER, "
                   "viste, bucket, chiavi service_role nel codice del browser)"))
    builtin = True
    cacheable = True

    def _sql(self, ctx):
        return sorted(f for f in ctx.files if f.lower().endswith(".sql"))

    def applicable(self, ctx: ProjectContext):
        # RLS matters only where an API exposes the tables: a SQLite schema or a
        # plain PostgreSQL behind a server would only produce noise.
        return uses_supabase(ctx), tr("il progetto non usa Supabase")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        state = SqlState()
        sql = self._sql(ctx)
        for rel in sql:  # migrations are named by date: path order is apply order
            text = _read(ctx.root / rel)
            if text:
                out += check_sql(rel, text, state)
        out += finish_sql(state)
        spa = _solo_browser(ctx)
        for rel in ctx.scan_files:
            out += _controlla_file(ctx, rel, spa)
        return out, tr_n(N_("un file SQL; solo i file del progetto, il database reale puo' essere diverso"),
                         N_("{n} file SQL; solo i file del progetto, il database reale puo' essere diverso"),
                         n=len(sql))


def _controlla_file(ctx: ProjectContext, rel: str, spa: bool) -> list[Finding]:
    """Un file del progetto che non e' SQL: configurazione del bundler, codice del browser, config.toml di
    Supabase, chiavi scritte nel file."""
    out: list[Finding] = []
    name = PurePosixPath(rel).name
    if name.startswith(("next.config.", "vite.config.")):
        out += check_build_config(rel, _read(ctx.root / rel))
    elif PurePosixPath(rel).suffix.lower() in _FRONTEND_EXT:
        text = _read(ctx.root / rel)
        if text and (_ENV_SERVIZIO.search(text) or _ADMIN.search(text)):
            out += check_browser(rel, text, spa)
    if name == "config.toml" and "supabase" in rel.lower():
        out += check_config(rel, _read(ctx.root / rel))
    return out + _chiavi_nel_file(ctx, rel, name)


def _chiavi_nel_file(ctx: ProjectContext, rel: str, name: str) -> list[Finding]:
    ext = PurePosixPath(rel).suffix.lower()
    if not (ext in _SECRET_FILES_EXT or name.startswith(".env")):
        return []
    if ".min." in name or name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        return []
    text = _read(ctx.root / rel)
    if text and ("eyJ" in text or "sb_secret_" in text or "sbp_" in text or "_SERVICE" in text
                 or "SECRET_KEY" in text):
        return check_keys(rel, text)
    return []


_DEP_FILES = {"package.json", "pyproject.toml", "pubspec.yaml", "go.mod", "Cargo.toml", "Gemfile",
              "composer.json", "deno.json", "import_map.json"}


def _solo_browser(ctx: ProjectContext) -> bool:
    """Un'app che gira solo nel browser (Vite, React, Vue...) senza un framework con il server (Next, Nuxt...)."""
    try:
        pkg = json.loads((ctx.root / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(pkg, dict):
        return False
    dip = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
    return bool(set(dip) & _SPA) and not (set(dip) & _SSR)


def uses_supabase(ctx: ProjectContext) -> bool:
    if any("supabase" in PurePosixPath(f).parts[:-1] for f in ctx.files):
        return True
    for rel in ctx.files:
        name = PurePosixPath(rel).name
        if name in _DEP_FILES or (name.startswith("requirements") and name.endswith(".txt")):
            if "supabase" in _read(ctx.root / rel).lower():
                return True
    return False


def _read(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_BYTES:
            return ""
        raw = path.read_bytes()
    except OSError:
        return ""
    if b"\0" in raw[:4096]:
        return ""
    return raw.decode("utf-8", errors="replace")
