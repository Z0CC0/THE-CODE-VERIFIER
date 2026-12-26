"""Correzioni del codice Python che hanno una sola soluzione sicura, e dei file sensibili tenuti in git.

Ogni correzione si propone solo se il file, con la modifica, si legge ancora (ast.parse); le chiamate su piu'
righe si toccano solo nei casi semplici, le altre vengono elencate.

- `timeout-mancante` (Bandit B113): `requests.get(url)` senza `timeout=` aspetta per sempre un server che non
  risponde. Si aggiunge `timeout=30`.
- `yaml-load` (B506): `yaml.load(testo)` senza Loader puo' creare oggetti Python dal file (e da PyYAML 6 non
  funziona nemmeno). Diventa `yaml.safe_load(testo)`.
- `shell-fisso` (B602): `subprocess.run("git status", shell=True)` con un comando fisso non ha bisogno della
  shell. Diventa `subprocess.run(["git", "status"])`.
- `usedforsecurity` (B324): `hashlib.md5(...)` usato per cache, nomi di file o impronte non di sicurezza. Si
  aggiunge `usedforsecurity=False`, che lo dichiara; dove serve alla sicurezza va invece sha256 (elencato).
- `file-sensibili`: `.env`, chiavi private, keystore e credenziali tenute in git. Si aggiungono a `.gitignore`
  e si tolgono dall'indice (`git rm --cached`): il file resta sul disco ma esce dai commit successivi.
  Solo su richiesta (`--only file-sensibili`), perche' cambia cosa contiene il repository.
"""

from __future__ import annotations

import ast
import fnmatch
import re
import shlex
from pathlib import Path, PurePosixPath

from tcv.lingua import N_, tr
from tcv.letture import righe as righe_di

REGOLE = ("timeout-mancante", "yaml-load", "shell-fisso", "usedforsecurity")
_METODI_REQUESTS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
_SUBPROCESS = {"run", "call", "check_call", "check_output", "Popen"}
# comandi interni di cmd.exe e programmi che su Windows sono file .cmd: senza shell non partono
_SOLO_CON_SHELL = {"dir", "echo", "copy", "del", "erase", "move", "ren", "rename", "type", "cls", "set", "start",
                   "mkdir", "md", "rmdir", "rd", "cd", "chdir", "ver", "vol", "path", "pushd", "popd", "mklink",
                   "title", "color", "pause", "exit", "call", "if", "for", "assoc", "ftype", "npm", "npx", "pnpm",
                   "yarn", "code", "tsc", "eslint", "prettier", "ng", "mvn", "gradle", "az", "gcloud", "firebase",
                   "vercel", "netlify", "electron-builder", "source", "export", "alias", "ulimit", "umask"}
_METACARATTERI = set("|&;<>()$`\\\"'*?[]#~%!{}\n=")
_SICUREZZA = re.compile(r"password|passwd|pwd|token|secret|segret|signature|firma|auth|hmac|salt|verif|integr|"
                        r"cert|login|sessio|nonce|otp|crypt|cifr", re.I)
_NON_SICUREZZA = re.compile(r"cache|etag|dedup|fingerprint|impronta|chiave|\bkey\b|_key\b|cache_key|_id\b|\bid_|"
                            r"nome|name|colore|color|bucket|shard|partition|seed|random|slug|filename|percorso|path",
                            re.I)


def _byte_a_col(riga: str, col: int) -> int:
    """ast conta le colonne in byte UTF-8."""
    return len(riga.encode("utf-8")[:col].decode("utf-8", errors="ignore"))


def _aggiungi_argomento(riga: str, col: int, argomento: str) -> str:
    """Aggiunge un argomento con nome prima della parentesi chiusa che sta alla colonna col."""
    dentro = riga[:col].rstrip()
    if dentro.endswith("("):
        return dentro + argomento + riga[col:]
    return dentro + (" " if dentro.endswith(",") else ", ") + argomento + riga[col:]


def _alias(albero: ast.AST, modulo: str) -> set[str]:
    nomi = set()
    for n in ast.walk(albero):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == modulo:
                    nomi.add(a.asname or a.name)
    return nomi


def _chiamate(albero: ast.AST, moduli: set[str], metodi: set[str]):
    for n in ast.walk(albero):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in metodi \
                and isinstance(n.func.value, ast.Name) and n.func.value.id in moduli:
            yield n


def _legge(testo: str, righe: list[str], cambi: dict[int, str], aggiunte: dict[int, str]) -> bool:
    nuove = []
    for i, r in enumerate(righe):
        nuove.append(cambi.get(i, r))
        if i in aggiunte:
            nuove.append(aggiunte[i])
    try:
        ast.parse("\n".join(nuove))
    except SyntaxError:
        return False
    return True


class _Modifiche:
    """Le righe del file e i cambi proposti dalle regole, con i loro motivi."""

    def __init__(self, rel: str, righe: list[str], note: list[str]):
        self.rel, self.righe, self.note = rel, righe, note
        self.cambi: dict[int, tuple[str, str, str]] = {}    # riga (da 0) -> (nuova, regola, motivo)
        self.aggiunte: dict[int, tuple[str, str, str]] = {}  # dopo la riga (da 0) -> (testo, regola, motivo)

    def cambia(self, i: int, nuova: str, regola: str, motivo: str) -> None:
        attuale = self.cambi[i][0] if i in self.cambi else self.righe[i]
        if attuale != self.righe[i]:
            return  # un'altra correzione ha gia' toccato la riga: si rifa' al giro dopo
        self.cambi[i] = (nuova, regola, motivo)

    def nota(self, c: ast.Call, testo: str) -> None:
        self.note.append(f"{self.rel}:{c.lineno}: {testo}")


_MOTIVO_TIMEOUT = N_("senza timeout la richiesta aspetta per sempre un server che non risponde")


def _timeout(m: _Modifiche, c: ast.Call) -> None:
    if any(k.arg == "timeout" for k in c.keywords):
        return
    if any(k.arg is None for k in c.keywords):
        m.nota(c, tr("requests con **argomenti: timeout da controllare a mano"))
        return
    righe = m.righe
    fine = c.end_lineno - 1  # type: ignore[operator]
    col = _byte_a_col(righe[fine], c.end_col_offset - 1)  # type: ignore[operator]
    if c.lineno == c.end_lineno:
        m.cambia(fine, _aggiungi_argomento(righe[fine], col, "timeout=30"), "timeout-mancante", tr(_MOTIVO_TIMEOUT))
    elif righe[fine].strip().startswith(")") and righe[fine - 1].rstrip().endswith(","):
        ind = len(righe[fine - 1]) - len(righe[fine - 1].lstrip())
        m.aggiunte[fine - 1] = (" " * ind + "timeout=30,", "timeout-mancante", tr(_MOTIVO_TIMEOUT))
    else:
        m.nota(c, tr("requests senza timeout su piu' righe: da sistemare a mano"))


def _yaml(m: _Modifiche, c: ast.Call) -> None:
    attr = c.func.attr  # type: ignore[attr-defined]
    loader = next((k for k in c.keywords if k.arg == "Loader"), None) or (c.args[1] if len(c.args) > 1 else None)
    if loader is not None:
        nome = ast.unparse(loader.value if isinstance(loader, ast.keyword) else loader)
        if "Safe" not in nome:
            m.nota(c, tr("yaml.{attr} con {nome}: crea oggetti Python dal file; se i file non usano tag !!python, "
                         "safe_load", attr=attr, nome=nome))
        return
    i = c.lineno - 1
    col = _byte_a_col(m.righe[i], c.func.end_col_offset)  # type: ignore[arg-type]
    inizio = col - len(attr)
    if m.righe[i][inizio:col] != attr:
        return
    m.cambia(i, m.righe[i][:inizio] + "safe_" + attr + m.righe[i][col:], "yaml-load",
             tr("safe_load legge solo dati (testi, numeri, elenchi), mai oggetti Python"))


def _comando_fisso(c: ast.Call) -> tuple[ast.keyword, list[str]] | None:
    """`shell=True` e le parti di un comando fisso su una riga che non ha bisogno della shell, o None."""
    shell = next((k for k in c.keywords if k.arg == "shell"), None)
    if shell is None or not (isinstance(shell.value, ast.Constant) and shell.value.value is True):
        return None
    if not c.args or not isinstance(c.args[0], ast.Constant) or not isinstance(c.args[0].value, str):
        return None
    comando = c.args[0].value
    if c.lineno != c.end_lineno or any(ch in _METACARATTERI for ch in comando):
        return None
    parti = shlex.split(comando)
    if not parti or parti[0].lower() in _SOLO_CON_SHELL or parti[0].lower().endswith((".bat", ".cmd")):
        return None
    return shell, parti


def _shell(m: _Modifiche, c: ast.Call) -> None:
    fisso = _comando_fisso(c)
    if fisso is None:
        return
    shell, parti = fisso
    i = c.lineno - 1
    riga = m.righe[i]
    a = _byte_a_col(riga, c.args[0].col_offset)
    b = _byte_a_col(riga, c.args[0].end_col_offset)  # type: ignore[arg-type]
    ks = _byte_a_col(riga, shell.col_offset)
    ke = _byte_a_col(riga, shell.end_col_offset)  # type: ignore[arg-type]
    prima = riga[:ks].rstrip()
    prima = prima[:-1] if prima.endswith(",") else prima
    if len(prima) < b or riga[ks:ke].replace(" ", "") != "shell=True":
        return
    dopo = riga[ke:]
    if not riga[:ks].rstrip().endswith(",") and dopo.lstrip().startswith(","):
        dopo = dopo.lstrip()[1:].lstrip()  # shell=True prima di altri argomenti con nome
        dopo = (", " + dopo) if not dopo.startswith(")") else dopo
    nuova = riga[:a] + "[" + ", ".join(f'"{p}"' for p in parti) + "]" + riga[b:len(prima)] + dopo
    m.cambia(i, nuova, "shell-fisso", tr("un comando fisso non ha bisogno della shell: niente interpretazione "
                                         "di caratteri speciali, e funziona uguale su Windows e Linux"))


def _hash(m: _Modifiche, c: ast.Call) -> None:
    if any(k.arg == "usedforsecurity" for k in c.keywords):
        return
    nome = c.func.attr  # type: ignore[attr-defined]
    if nome == "new" and not (c.args and isinstance(c.args[0], ast.Constant)
                              and str(c.args[0].value).lower() in ("md5", "sha1")):
        return
    i, f = c.lineno - 1, c.end_lineno - 1  # type: ignore[operator]
    contesto = " ".join(m.righe[i:f + 1])
    if _SICUREZZA.search(contesto) or not _NON_SICUREZZA.search(contesto):
        m.nota(c, tr("hashlib.{nome}: se serve alla sicurezza usa sha256, se no aggiungi usedforsecurity=False "
                     "(TCV non lo sa dire da qui)", nome=nome))
        return
    if c.lineno != c.end_lineno:
        return
    col = _byte_a_col(m.righe[f], c.end_col_offset - 1)  # type: ignore[operator]
    m.cambia(f, _aggiungi_argomento(m.righe[f], col, "usedforsecurity=False"), "usedforsecurity",
             tr("l'impronta serve a riconoscere un dato (cache, nome, chiave), non a proteggerlo"))


# regola -> (modulo, funzioni chiamate, correzione di una chiamata), nell'ordine in cui si applicano
_REGOLE_CODICE = (
    ("timeout-mancante", "requests", _METODI_REQUESTS, _timeout),
    ("yaml-load", "yaml", {"load", "load_all"}, _yaml),
    ("shell-fisso", "subprocess", _SUBPROCESS, _shell),
    ("usedforsecurity", "hashlib", {"md5", "sha1", "new"}, _hash),
)


def codice(rel: str, testo: str, Correzione, note: list[str], vuole) -> list:
    try:
        albero = ast.parse(testo)
    except SyntaxError:
        return []
    m = _Modifiche(rel, righe_di(testo), note)
    for regola, modulo, metodi, correggi in _REGOLE_CODICE:
        if vuole(regola):
            for c in _chiamate(albero, _alias(albero, modulo), metodi):
                correggi(m, c)
    righe, cambi, aggiunte = m.righe, m.cambi, m.aggiunte
    # tutte insieme devono lasciare un file che si legge; se no nessuna
    if (cambi or aggiunte) and not _legge(testo, righe, {k: v[0] for k, v in cambi.items()},
                                          {k: v[0] for k, v in aggiunte.items()}):
        note.append(tr("{rel}: correzioni del codice non applicabili senza rompere il file: da fare a mano", rel=rel))
        return []
    out = [Correzione(rel, i + 1, righe[i], nuova, regola, motivo) for i, (nuova, regola, motivo) in sorted(cambi.items())]
    out += [Correzione(rel, i + 1, righe[i], testo_, regola, motivo, dopo_la_riga=True)
            for i, (testo_, regola, motivo) in sorted(aggiunte.items())]
    return out


# ------------------------------------------------------------------ file sensibili
SENSIBILI = [".env", ".env.local", ".env.production", ".env.development", ".env.prod", ".env.dev", "*.pem",
             "*.key", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.p12", "*.pfx", "*.keystore", "*.jks",
             "credentials.json", "service-account*.json", "*.kdbx", ".htpasswd", "terraform.tfstate",
             "terraform.tfstate.backup", ".pypirc", "*.ppk"]
_ESEMPI = re.compile(r"\.(?:example|sample|template|dist|tmpl)$|example|esempio|fixture|testdata|/tests?/", re.I)


def _schema_sensibile(root: Path, rel: str) -> str | None:
    """Lo schema di SENSIBILI a cui corrisponde il file, se e' davvero un file con segreti."""
    nome = PurePosixPath(rel).name
    if _ESEMPI.search(rel) or nome.endswith(".pub"):
        return None
    schema = next((s for s in SENSIBILI if fnmatch.fnmatch(nome, s)), None)
    if schema not in ("*.key", "*.pem"):
        return schema
    try:
        testa = (root / rel).read_text(encoding="utf-8", errors="replace")[:4000]
    except OSError:
        return None
    return schema if "PRIVATE KEY" in testa else None  # certificati pubblici e file .key che non sono chiavi


def _voci_gitignore(trovati: list[tuple[str, str]], gia: set[str]) -> list[str]:
    nuove: list[str] = []
    for rel, schema in trovati:
        voce = "/" + rel if schema in (".env", "credentials.json") and "/" in rel else schema
        if voce not in gia and schema not in gia and voce not in nuove:
            nuove.append(voce)
    return nuove


def sensibili(root: Path, tracciati: list[str], Correzione, note: list[str]) -> list:
    """File sensibili in git -> una riga in .gitignore e `git rm --cached` per ognuno."""
    trovati = [(rel, schema) for rel in tracciati if (schema := _schema_sensibile(root, rel)) is not None]
    if not trovati:
        return []
    gi = root / ".gitignore"
    esistente = gi.read_text(encoding="utf-8", errors="replace") if gi.is_file() else ""
    nuove = _voci_gitignore(trovati, {r.strip() for r in esistente.splitlines()})
    out = []
    motivo = tr("file con segreti fuori dai commit successivi (resta sul disco)")
    if nuove:
        blocco = "\n# " + tr("file con segreti (tcv fix --only file-sensibili)") + "\n" + "\n".join(nuove)
        righe = righe_di(esistente)
        if righe:
            out.append(Correzione(".gitignore", len(righe), righe[-1], blocco, "file-sensibili", motivo,
                                  dopo_la_riga=True))
        else:
            out.append(Correzione(".gitignore", 0, esistente, blocco.lstrip("\n") + "\n", "file-sensibili", motivo))
    for rel, _ in trovati:
        out.append(Correzione(rel, 0, "", "", "file-sensibili", motivo, comando=["git", "rm", "--cached", "--quiet",
                                                                                  "--", rel]))
    note.append(tr("file sensibili: {file} restano nella storia di git; se contengono "
                   "chiavi o password vere vanno cambiate (chi ha il repository le ha gia')",
                   file=", ".join(r for r, _ in trovati)))
    return out
