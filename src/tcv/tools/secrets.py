"""Built-in secret scanner: works without installing anything.

It covers the files on disk, not the Git history (gitleaks does). Two levels:

- known formats (cloud keys, bot tokens, private keys...): a precise pattern,
  reported as high;
- generic assignments (`password = "..."`): reported as medium, only when the
  value looks random and is not a placeholder.

The secret never enters the report: only its kind and position. A file ignored
by Git (e.g. `.env`) is where secrets should be, so it is reported as info.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import LOCKFILES, NON_LETTO_GRANDE, NON_LETTO_RIGHE, ProjectContext
from tcv.letture import binario, decodifica, leggi_testo
from tcv.models import Category, Finding, Severity
from tcv.runner import run, which
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr
from tcv.letture import righe as righe_di

MAX_BYTES = 1_000_000
MAX_LINE = 2_000  # longer lines are minified code or data
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".pdf", ".zip", ".gz", ".xz", ".7z", ".tar",
    ".exe", ".dll", ".so", ".dylib", ".ex4", ".ex5", ".whl", ".pyc", ".woff", ".woff2", ".ttf", ".otf",
    ".mp3", ".mp4", ".wav", ".db", ".sqlite", ".parquet", ".npy", ".npz", ".pkl", ".svg", ".map",
}

_B64 = r"[A-Za-z0-9_\-]"
# (rule id, what it is, cheap text that must be on the line, pattern)
KNOWN: list[tuple[str, str, str, re.Pattern]] = [
    ("private-key", M_("chiave privata"), "PRIVATE KEY",
     re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("aws-access-key", M_("chiave di accesso AWS"), "A",
     re.compile(r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b")),
    ("github-token", M_("token GitHub"), "gh", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b")),
    ("github-token", M_("token GitHub"), "github_pat_", re.compile(r"\b(github_pat_[A-Za-z0-9_]{60,})\b")),
    ("gitlab-token", M_("token GitLab"), "glpat-", re.compile(rf"\b(glpat-{_B64}{{20,}})")),
    ("slack-token", M_("token Slack"), "xox", re.compile(r"\b(xox[abeoprs]-[A-Za-z0-9-]{20,})")),
    ("slack-webhook", M_("webhook Slack"), "hooks.slack.com",
     re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})")),
    ("discord-webhook", M_("webhook Discord"), "/api/webhooks/",
     re.compile(rf"(https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d{{17,20}}/{_B64}{{60,}})")),
    ("telegram-bot-token", M_("token di un bot Telegram"), ":AA", re.compile(rf"(?<!\d)(\d{{8,10}}:AA{_B64}{{33}})(?![\w-])")),
    ("stripe-key", M_("chiave Stripe di produzione"), "k_live_", re.compile(r"\b([rs]k_live_[A-Za-z0-9]{20,})\b")),
    ("google-api-key", M_("chiave API Google"), "AIza", re.compile(rf"\b(AIza{_B64}{{35}})(?![\w-])")),
    ("ai-service-key", M_("chiave di un servizio IA"), "sk-",
     re.compile(rf"(?<![\w-])(sk-(?:[a-z]+\d*-)+{_B64}{{40,}}|sk-[A-Za-z0-9]{{48}})(?![\w-])")),
    ("sendgrid-key", M_("chiave SendGrid"), "SG.", re.compile(rf"\b(SG\.{_B64}{{22}}\.{_B64}{{43}})(?![\w-])")),
    ("npm-token", M_("token npm"), "npm_", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("pypi-token", M_("token PyPI"), "pypi-", re.compile(rf"\b(pypi-AgE{_B64}{{50,}})")),
    ("password-in-url", M_("password dentro un indirizzo"), "://",
     re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s:/@\"'<>{}$%]+:([^\s:/@\"'<>{}$%]{6,})@[\w.\-]+", re.I)),
]

_GENERIC = re.compile(
    r"""(?<![\w.\-])(?P<name>[\w.\-]*(?:passw(?:or)?d|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[\w\-]*)
        ["']?\]?\s*(?::\s*\w+\s*)?(?:=|:|=>)\s*
        (?:[rbuRBU]{0,2}(?P<q>["'])(?P<quoted>[^"'\s]{8,200})(?P=q)|(?P<bare>[^\s"'#;,(){}\[\]]{16,200})\s*(?:[;\#].*)?$)""",
    re.I | re.X)
_BARE_VALUES = (".env", ".ini", ".cfg", ".conf", ".properties", ".yml", ".yaml", ".toml")
_PLACEHOLDER = re.compile(
    r"example|esempio|sample|changeme|change[_-]me|placeholder|dummy|fake|mock|test|your|tuo|tua|insert|inserisci|"
    r"redacted|xxx|\*\*\*|\.\.\.|<|\$\{|\{\{|%\(|1234567|abcdef|password|secret|token", re.I)
# Names that end like this hold a reference to a secret, not the secret.
_NOT_A_SECRET = re.compile(r"(?:name|path|file|url|uri|type|field|header|prefix|env|var|id|label|len|length|ttl|regex|pattern)$", re.I)


def entropy(text: str) -> float:
    """Shannon entropy in bits per character (random base64 is above 4)."""
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values()) if n else 0.0


def looks_random(value: str) -> bool:
    if _PLACEHOLDER.search(value) or not re.search(r"\d", value) or not re.search(r"[A-Za-z]", value):
        return False
    if re.fullmatch(r"[\w.\-]+\.\w{1,5}|[a-z]+(?:[_\-./:][a-z0-9]+)+|v?\d+(?:\.\d+)+.*", value):
        return False  # file name, dotted or dashed identifier, version
    return entropy(value) >= (3.0 if len(value) < 16 else 3.4)


# Il corpo di una chiave privata dopo l'intestazione: almeno 40 caratteri base64 di fila (una riga PEM ne ha 64).
_CORPO_CHIAVE = re.compile(r"[A-Za-z0-9+/]{40,}")
RIGHE_DEL_CORPO = 5  # righe guardate dopo l'intestazione (Proc-Type e DEK-Info delle chiavi cifrate, una riga vuota)


def ha_corpo(resto: str) -> bool:
    """Dopo l'intestazione `-----BEGIN ... PRIVATE KEY-----` (`resto`: cio' che la segue sulla riga e le righe dopo)
    c'e' il corpo della chiave, anche dentro un testo scritto su una riga con \\n. La sola intestazione (in un
    collaudo, in un'espressione regolare, in un messaggio) non e' una chiave."""
    resto = resto.split("-----END", 1)[0].replace("\\n", "\n").replace("\\r", "\n")
    return bool(_CORPO_CHIAVE.search(resto))


def check_line(line: str, bare_values: bool = False, dopo: str | None = None) -> tuple[str, str, Severity] | None:
    """(rule, what it is, severity) of the secret on this line, if any. `dopo`: the lines that follow; with it a
    private key needs its body (see ha_corpo), without it (snippets, strings of a binary) the header is enough."""
    for rule, label, hint, pattern in KNOWN:
        if hint not in line:
            continue
        m = pattern.search(line)
        if not m:
            continue
        if rule == "private-key" and dopo is not None and not ha_corpo(line[m.end():] + "\n" + dopo):
            continue
        value = m.group(1) if pattern.groups else ""
        if rule == "password-in-url":
            if _PLACEHOLDER.search(value) or value.lower() in ("postgres", "pass", "admin", "user", "root"):
                continue
            return rule, label, Severity.HIGH
        if value and (re.search(r"EXAMPLE|(.)\1{7}", value) or entropy(value) < 3.0):
            continue  # documentation samples such as AKIAIOSFODNN7EXAMPLE
        return rule, label, Severity.HIGH
    for m in _GENERIC.finditer(line):
        value = m.group("quoted") or (m.group("bare") if bare_values else None)
        if value and not _NOT_A_SECRET.search(m.group("name")) and looks_random(value):
            return "generic-secret", M_("valore riservato in '{nome}'", nome=m.group("name")), Severity.MEDIUM
    return None


MASCHERA = "***"
# Il corpo di una chiave in formato PEM (le righe tra BEGIN e END): solo caratteri base64, niente spazi.
_CORPO_PEM = re.compile(r"^\s*[A-Za-z0-9+/]{40,}={0,2}\s*$")


def _copri(valore: str) -> str:
    """I primi caratteri dei token lunghi restano (dicono di che tipo sono, non bastano a usarli)."""
    return valore[:4] + MASCHERA if len(valore) >= 20 else MASCHERA


def _vero_noto(rule: str, valore: str) -> bool:
    """Lo stesso giudizio di check_line su un valore trovato da un formato noto."""
    if rule == "password-in-url":
        return not (_PLACEHOLDER.search(valore) or valore.lower() in ("postgres", "pass", "admin", "user", "root"))
    return not (re.search(r"EXAMPLE|(.)\1{7}", valore) or entropy(valore) < 3.0)


def maschera(testo: str, bare_values: bool = False) -> str:
    """Il testo con i segreti coperti, per gli estratti di codice e i messaggi che finiscono nei report: una chiave
    nella riga accanto a un altro risultato non deve arrivare in report.html, report.json o nel SARIF. Le stesse
    regole di check_line: formati noti (si vede l'inizio del token) e assegnazioni con un valore che sembra casuale."""
    if not testo:
        return testo
    if _CORPO_PEM.match(testo):
        return MASCHERA
    # (inizio, prima i formati noti, fine, al posto di)
    pezzi = _pezzi_noti(testo) + _pezzi_generici(testo, bare_values)
    if not pezzi:
        return testo
    out, fine = [], 0
    for a, _prima, b, nuovo in sorted(pezzi):
        if a < fine:
            continue  # due regole sullo stesso valore
        out += [testo[fine:a], nuovo]
        fine = b
    return "".join(out) + testo[fine:]


def _pezzi_noti(testo: str) -> list[tuple[int, int, int, str]]:
    """I token di un formato noto da coprire in `testo`: se ne lascia vedere l'inizio."""
    pezzi: list[tuple[int, int, int, str]] = []
    for rule, _label, hint, pattern in KNOWN:
        if hint not in testo or not pattern.groups:
            continue
        for m in pattern.finditer(testo):
            if _vero_noto(rule, m.group(1)):
                pezzi.append((m.start(1), 0, m.end(1), MASCHERA if rule == "password-in-url" else _copri(m.group(1))))
    for hint, pattern in SOLO_DA_COPRIRE:
        if hint in testo:
            pezzi += [(m.start(1), 0, m.end(1), _copri(m.group(1))) for m in pattern.finditer(testo)]
    return pezzi


# Formati che questo strumento non segnala (li trova gitleaks) ma che maschera() copre negli estratti di codice e
# nei messaggi: un token in chiaro nella riga accanto a un altro risultato non deve finire nei report o nel prompt.
# (testo che deve esserci, valore da coprire nel gruppo 1)
SOLO_DA_COPRIRE: list[tuple[str, re.Pattern]] = [
    ("hf_", re.compile(r"\b(hf_[A-Za-z0-9]{30,})\b")),                                     # Hugging Face
    ("AccountKey=", re.compile(r"AccountKey=([A-Za-z0-9+/]{40,}={0,2})")),                    # Azure Storage
    ("shp", re.compile(r"\b(shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32})\b")),                        # Shopify
    ("SK", re.compile(r"\b(SK[0-9a-fA-F]{32})\b")),                                         # Twilio
    ("eyJ", re.compile(rf"\b(eyJ{_B64}{{10,}}\.eyJ{_B64}{{10,}}\.{_B64}{{10,}})")),            # JWT
    ("earer", re.compile(r"\b[Bb]earer\s+([A-Za-z0-9._~+/\-]{20,}=*)")),                     # Authorization
    ("dp.", re.compile(r"\b(dp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,})\b")),          # Doppler
    ("lin_", re.compile(r"\b(lin_(?:api|oauth)_[A-Za-z0-9]{40,})\b")),                        # Linear
]


def _pezzi_generici(testo: str, bare_values: bool) -> list[tuple[int, int, int, str]]:
    """I valori assegnati a un nome da segreto che sembrano casuali (anche senza virgolette con `bare_values`)."""
    pezzi: list[tuple[int, int, int, str]] = []
    for m in _GENERIC.finditer(testo):
        gruppo = "quoted" if m.group("quoted") else ("bare" if bare_values and m.group("bare") else None)
        if gruppo and not _NOT_A_SECRET.search(m.group("name")) and looks_random(m.group(gruppo)):
            pezzi.append((m.start(gruppo), 1, m.end(gruppo), MASCHERA))
    return pezzi


def valori_nudi(path: str | None) -> bool:
    """Nei file .env e di configurazione un valore senza virgolette puo' essere un segreto."""
    if not path:
        return False
    nome = PurePosixPath(path).name
    return nome.startswith(".env") or PurePosixPath(path).suffix.lower() in _BARE_VALUES


def _git_ignored(ctx: ProjectContext, paths: list[str]) -> set[str]:
    git = which("git")
    if not (ctx.is_git_repo and git and paths):
        return set()
    out: set[str] = set()
    for i in range(0, len(paths), 100):  # command line length limit on Windows
        res = run([git, "-c", "core.quotepath=off", "check-ignore", "--", *paths[i:i + 100]], cwd=ctx.root, timeout=60)
        out |= {p.strip().strip('"') for p in res.stdout.splitlines()}
    return out


# File che non dovrebbero mai stare in un repository, qualunque cosa contengano.
_SENSIBILI = re.compile(
    r"(?:^|/)(?:\.env(?:\.(?!example$|sample$|template$|dist$|defaults?$|schema$)[\w-]+)?"
    r"|id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:p12|pfx|jks|keystore|kdbx|ppk)"
    r"|\.git-credentials|\.netrc|_netrc|credentials\.json|service[-_]?account[^/]*\.json)$", re.I)
_CREDENZIALI_IN = re.compile(r"(?:^|/)(?:\.npmrc|\.pypirc)$", re.I)
_TOKEN_IN = re.compile(r"_authToken\s*=\s*\S|^\s*password\s*[=:]\s*\S", re.I | re.M)


def _in_git(ctx: ProjectContext) -> list[str]:
    git = which("git")
    if not (ctx.is_git_repo and git):
        return []
    res = run([git, "-c", "core.quotepath=off", "ls-files", "-z"], cwd=ctx.root, timeout=60)
    return [p for p in res.stdout.split("\0") if p] if res.returncode == 0 else []


def file_sensibili(ctx: ProjectContext) -> list[Finding]:
    """File salvati in git che di solito contengono segreti: .env, chiavi private, keystore, credenziali."""
    out = []
    for rel in _in_git(ctx):
        motivo = None
        if _SENSIBILI.search(rel):
            motivo = M_("di solito contiene password, chiavi o token")
        elif _CREDENZIALI_IN.search(rel):
            if _TOKEN_IN.search(leggi_testo(ctx.root / rel) or ""):
                motivo = M_("contiene un token o una password del registro dei pacchetti")
        if motivo:
            out.append(Finding(
                tool="secrets", rule_id="file-sensibile", severity=Severity.HIGH, category=Category.SECRET, path=rel,
                message=M_("{nome} e' salvato nel repository e {motivo}: toglierlo da git (git rm --cached), "
                           "aggiungerlo a .gitignore e cambiare le credenziali, che restano nella storia",
                           nome=PurePosixPath(rel).name, motivo=motivo),
                cwe=["CWE-538"], confidence="medium"))
    return out


class Secrets(Tool):
    name = "secrets"
    description = N_("Interno: password, chiavi e token scritti nei file (senza la storia Git)")
    builtin = True
    cacheable = True

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        for rel in ctx.scan_files:
            name = PurePosixPath(rel).name
            ext = PurePosixPath(rel).suffix.lower()
            if ext in SKIP_EXT or name in LOCKFILES or ".min." in name:
                continue
            full = ctx.root / rel
            try:
                dimensione = full.stat().st_size
                if dimensione > MAX_BYTES:  # non letto: si dice fra le lacune di copertura
                    ctx.segna_non_letto(self.name, rel, NON_LETTO_GRANDE,
                                        M_("{mb} MB", mb=f"{dimensione / 1_000_000:.1f}"))
                    continue
                raw = full.read_bytes()
            except OSError:
                ctx.segna_non_testo(self.name, rel)
                continue
            if binario(raw):
                continue  # binary (UTF-16 e UTF-32 con BOM sono testo)
            bare = valori_nudi(rel)
            lunghe = 0
            righe = righe_di(decodifica(raw))
            for n, line in enumerate(righe, 1):
                if len(line) > MAX_LINE:  # codice minimizzato o dati: la riga non si guarda, ma si conta
                    lunghe += 1
                    continue
                hit = check_line(line, bare, "\n".join(righe[n:n + RIGHE_DEL_CORPO]))
                if hit:
                    rule, label, sev = hit
                    out.append(Finding(
                        tool=self.name, rule_id=rule, severity=sev, category=Category.SECRET, path=rel, line=n,
                        message=M_("{cosa} nel file: chi legge il codice puo' usarla. Spostarla in una variabile "
                                   "d'ambiente e sostituirla, perche' va considerata gia' nota", cosa=label),
                        cwe=["CWE-798"], confidence="high" if sev is Severity.HIGH else "medium"))
            if lunghe:
                ctx.segna_non_letto(self.name, rel, NON_LETTO_RIGHE, M_("righe lunghe: {n}", n=lunghe))
        ignored = _git_ignored(ctx, sorted({f.path for f in out if f.path}))
        for f in out:
            if f.path in ignored:
                f.original_severity, f.severity = f.severity, Severity.INFO
                f.nota(M_("Gravita' ridotta: {motivo}",
                          motivo=M_("il file e' ignorato da Git, quindi non viene pubblicato")))
        out += file_sensibili(ctx)
        dettaglio = [tr("solo i file attuali: per la storia Git serve gitleaks")] if ctx.is_git_repo else []
        saltati = [tipo for tipo, _ in ctx.non_letti_di(self.name).values()]
        if saltati.count(NON_LETTO_GRANDE):
            dettaglio.append(tr("file oltre 1 MB non letti: {n}", n=saltati.count(NON_LETTO_GRANDE)))
        if saltati.count(NON_LETTO_RIGHE):
            dettaglio.append(tr("file con righe oltre 2000 caratteri: {n} (quelle righe non lette)",
                                n=saltati.count(NON_LETTO_RIGHE)))
        return out, "; ".join(dettaglio)
