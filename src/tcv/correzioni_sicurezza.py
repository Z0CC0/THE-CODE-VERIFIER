"""Correzioni di sicurezza e di difetti nel codice Python e JavaScript che hanno una sola soluzione chiara.

Ogni correzione e' legata a una regola di TCV che segnala quel caso (nel motivo c'e' il nome della regola): senza
una regola che lo segnala non si corregge niente. Quelle che cambiano cio' che il programma fa in qualche caso
sono «non sicure» (`sicura=False`): si vedono come proposta e si applicano solo scelte una per una.

Python:
- `confronto-non-costante` (regola omonima): `firma == attesa` -> `hmac.compare_digest(firma, attesa)`, solo
  sulle righe segnalate. Non sicura (i due valori devono essere testi ASCII o bytes).
- `tar-senza-filtro` (bandit B202): `archivio.extractall(d)` -> `extractall(d, filter="data")`. Non sicura:
  rifiuta gli archivi con percorsi assoluti o collegamenti fuori dalla cartella, e il parametro c'e' da Python
  3.12 (e 3.8.17, 3.9.17, 3.10.12, 3.11.4): si guarda la versione chiesta dal progetto.
- `random-per-segreti` (crittografia, cripto-random-segreto): `random.choice(...)` -> `secrets.choice(...)` o
  `random.SystemRandom().choice(...)`. Non sicura (niente piu' seme ripetibile).
- `mktemp` (bandit B306): `tempfile.mktemp()` -> `tempfile.NamedTemporaryFile(delete=False).name`. Non sicura
  (il file vuoto ora esiste).
- `jinja2-autoescape` (bandit B701): `jinja2.Environment(...)` senza autoescape -> `autoescape=select_autoescape()`.
  Non sicura (le variabili nei modelli HTML si vedono come testo, non come HTML).
- `cookie-insicuro` (web, web-cookie): `set_cookie(...)` di un cookie di sessione -> `secure=True, httponly=True,
  samesite="Lax"` (solo quelli che mancano). Non sicura (su http locale il cookie non parte piu').
- `jwt-senza-firma` (web, web-jwt-non-verificato): `jwt.decode(t, k, algorithms=[...], options={"verify_signature":
  False})` -> firma verificata. Solo se la chiave e gli algoritmi ci sono gia'. Non sicura.
- `send-file-percorso` (flow, external-to-path): `send_file(f"dir/{nome}")` -> `send_from_directory("dir", nome)`,
  solo sulle righe segnalate, tutte in una correzione. Non sicura.
- `certificato-non-controllato` (bandit B501): `verify=False` si elenca e basta (spesso e' voluto per un server
  locale).
- `debugger-dimenticato` (ruff T100): `breakpoint()`, `pdb.set_trace()` tolti (con l'`import pdb` che resta senza
  usi; `pass` dove il blocco resterebbe vuoto). Sicura.
- `dataclass-mutabile` (ruff RUF008): `x: list = []` in una dataclass -> `field(default_factory=list)`. Sicura.
- `lock-inutile` (ruff PLW2101): `with threading.Lock():` -> un lock creato una volta a livello di modulo. Non
  sicura (ora protegge davvero: le chiamate si aspettano).
- `confronto-nan` (ruff PLW0177): `x == np.nan` -> `np.isnan(x)`. Non sicura (il ramo, mai preso, ora si prende).
- `sql-concatenato` (bandit B608): `execute("... '" + nome + "'")` -> segnaposto e parametri, solo con i valori tra
  apici e un solo driver riconosciuto (`?` sqlite3, `%s` psycopg/MySQL, `:nome` con text di SQLAlchemy). Non sicura.
- `numero-nan` (regola omonima): `x = float(v)` -> controllo `math.isfinite`, campo Pydantic `float` ->
  `Field(allow_inf_nan=False)` (o `confloat` con Pydantic 1), solo sulle righe segnalate. Non sicura.

JavaScript/TypeScript:
- `confronto-non-costante`: `firma === attesa` -> `crypto.timingSafeEqual` con il controllo del tipo e della
  lunghezza prima, solo se il file usa gia' il modulo crypto di Node. Non sicura.

Una correzione che deve cambiare due punti lontani del file (un import in cima, un lock a livello di modulo)
diventa una correzione del file intero, cosi' non si applica mai a meta'; due di queste della stessa regola
(due campi Pydantic che chiedono tutti e due `Field`) diventano una, con l'import scritto una volta. Le righe su
cui chi ha scritto il codice ha gia' deciso (`tcv: ignore`, `# nosec`, `# noqa`, `eslint-disable-line` e
`eslint-disable-next-line`, senza codici o con quello della regola) non si toccano e non hanno note. Un file si
legge (ast.parse) solo se contiene le parole che servono a qualche correzione; un caso imprevisto in una correzione
diventa una nota e non ferma le altre.

Non fatte perche' nessuna regola di TCV le segnala: `tarfile.extract` e `shutil.unpack_archive` senza filtro
(bandit B202 guarda solo extractall), lxml senza parser sicuro (bandit 1.9 non ha piu' B320/B410),
`ssl.SSLContext(PROTOCOL_TLSv1)` (B502 solo per ssl_version= di wrap_socket), ruamel `typ="unsafe"`, `open()`
senza with, `asyncio.Task(c())`, `math.isclose(a, 0)`. `hasattr(o, "__call__")` lo segnala ruff (B004), che ha
gia' la sua correzione.
"""

from __future__ import annotations

import ast
import difflib
import itertools
import re
import tomllib
from pathlib import Path

from tcv.lingua import N_, tr
from tcv.tools.sorgente import py_alias, py_completo, py_kw

REGOLE: tuple[str, ...] = (
    "confronto-non-costante", "tar-senza-filtro", "random-per-segreti", "mktemp", "jinja2-autoescape",
    "cookie-insicuro", "jwt-senza-firma", "send-file-percorso", "certificato-non-controllato",
    "debugger-dimenticato", "dataclass-mutabile", "lock-inutile", "confronto-nan", "sql-concatenato", "numero-nan")
REGOLE_JS: tuple[str, ...] = ("confronto-non-costante",)
ESTENSIONI_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")


# ===================================================================== il file e le modifiche
class _File:
    """Il testo di un file Python (a capo \\n), il suo albero e le correzioni proposte."""

    def __init__(self, root: Path, rel: str, testo: str, Correzione, note: list[str]):
        self.root, self.rel, self.Correzione, self.note = root, rel, Correzione, note
        self.testo = testo.replace("\r\n", "\n")
        self.albero = ast.parse(self.testo)
        self.alias = py_alias(self.albero)
        self.righe = self.testo.split("\n")
        self.inizi = [0]
        for r in self.righe:
            self.inizi.append(self.inizi[-1] + len(r) + 1)
        self.nodi = list(ast.walk(self.albero))   # una volta sola: ogni correzione li scorre
        self.padri: dict[int, ast.AST] = {}
        for n in self.nodi:
            for figlio in ast.iter_child_nodes(n):
                self.padri[id(figlio)] = n
        self._chiamate: list[tuple[ast.Call, str]] | None = None
        self.out: list = []

    # --------------------------------------------------------------- posizioni e testi
    def pos(self, riga: int, col_byte: int) -> int:
        """L'indice nel testo di (riga da 1, colonna in byte UTF-8 come le da' ast)."""
        testo_riga = self.righe[riga - 1]
        return self.inizi[riga - 1] + len(testo_riga.encode("utf-8")[:col_byte].decode("utf-8", errors="ignore"))

    def inizio(self, n: ast.AST) -> int:
        return self.pos(n.lineno, n.col_offset)  # type: ignore[attr-defined]

    def fine(self, n: ast.AST) -> int:
        return self.pos(n.end_lineno, n.end_col_offset)  # type: ignore[attr-defined]

    def src(self, n: ast.AST) -> str:
        return self.testo[self.inizio(n):self.fine(n)]

    def sostituito(self, cambi: list[tuple[int, int, str]], testo: str | None = None) -> str:
        """Il testo con i pezzi [a, b) sostituiti (non sovrapposti)."""
        testo = self.testo if testo is None else testo
        for a, b, nuovo in sorted(cambi, key=lambda c: -c[0]):
            testo = testo[:a] + nuovo + testo[b:]
        return testo

    def padre(self, n: ast.AST) -> ast.AST | None:
        return self.padri.get(id(n))

    def nota(self, riga: int | None, testo: str) -> None:
        regola = re.split(r"[ :(]", testo, maxsplit=1)[0]
        if riga and 0 < riga <= len(self.righe) and _deciso(self.righe[riga - 1], regola):
            return  # riga gia' decisa da chi ha scritto il codice: niente da dire
        self.note.append(f"{self.rel}:{riga}: {testo}" if riga else f"{self.rel}: {testo}")

    def chiamate(self) -> list[tuple[ast.Call, str]]:
        if self._chiamate is None:
            self._chiamate = [(n, py_completo(n.func, self.alias) or "") for n in self.nodi if isinstance(n, ast.Call)]
        return self._chiamate

    def modulo(self, nome: str) -> str | None:
        """Il nome locale con cui e' importato il modulo `nome` (`import numpy as np` -> np), o None."""
        for n in self.albero.body:
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.name == nome:
                        return a.asname or a.name
        return None

    def importato(self, completo: str) -> str | None:
        """Il nome locale di `completo` importato con from (`from dataclasses import field` -> field), o None."""
        for locale, nome in self.alias.items():
            if nome == completo and any(isinstance(n, ast.ImportFrom) for n in self.albero.body):
                return locale
        return None

    # --------------------------------------------------------------- import e righe nuove a livello di modulo
    def dopo_gli_import(self) -> int:
        """L'indice nel testo dove aggiungere una riga a livello di modulo: dopo gli import in cima (o dopo il
        docstring), all'inizio di una riga."""
        corpo = self.albero.body
        riga = 0
        i = 0
        if corpo and isinstance(corpo[0], ast.Expr) and isinstance(corpo[0].value, ast.Constant) \
                and isinstance(corpo[0].value.value, str):
            riga = corpo[0].end_lineno or 0
            i = 1
        while i < len(corpo) and isinstance(corpo[i], (ast.Import, ast.ImportFrom)):
            riga = corpo[i].end_lineno or riga
            i += 1
        return self.inizi[min(riga, len(self.righe))]

    def dopo_gli_import_della_libreria(self) -> int | None:
        """Dove mettere un `import modulo` della libreria standard: dopo l'ultimo `import x` della libreria standard
        fra gli import in cima (come li ordina isort), None se non ce n'e' nessuno."""
        import sys

        riga = None
        for n in self.albero.body:
            if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                continue
            if not isinstance(n, (ast.Import, ast.ImportFrom)):
                break
            if isinstance(n, ast.Import) and all(a.name.split(".")[0] in sys.stdlib_module_names for a in n.names):
                riga = n.end_lineno
        return self.inizi[min(riga, len(self.righe))] if riga else None

    def con_riga_in_cima(self, riga_nuova: str, testo: str) -> str:
        """Il testo (gia' modificato piu' in basso) con una riga in piu' dopo gli import (un `import` della libreria
        standard accanto agli altri della libreria standard)."""
        a = self.dopo_gli_import_della_libreria() if riga_nuova.startswith("import ") else None
        if a is None:
            a = self.dopo_gli_import()
        if testo[:a] != self.testo[:a]:
            raise ValueError("cambio sopra gli import")
        prima = testo[:a]
        if prima and not prima.endswith("\n"):
            prima += "\n"
        return prima + riga_nuova + "\n" + testo[a:]

    def con_nome_importato(self, modulo: str, nome: str, testo: str) -> str | None:
        """Il testo con `nome` aggiunto a un `from modulo import ...` su una riga sola; None se non c'e'."""
        for n in self.albero.body:
            if isinstance(n, ast.ImportFrom) and n.module == modulo and n.level == 0 and n.lineno == n.end_lineno \
                    and not any(a.name == "*" for a in n.names):
                riga = self.righe[n.lineno - 1]
                fine = self.pos(n.end_lineno, n.end_col_offset)  # type: ignore[arg-type]
                a = self.inizi[n.lineno - 1]
                if ")" in riga[: fine - a]:
                    chiusa = a + riga.rindex(")", 0, fine - a)
                    return testo[:chiusa].rstrip().rstrip(",") + f", {nome})" + testo[chiusa + 1:] \
                        if testo[:fine] == self.testo[:fine] else None
                if testo[:fine] != self.testo[:fine]:
                    return None
                return testo[:fine] + f", {nome}" + testo[fine:]
        return None

    # --------------------------------------------------------------- le correzioni
    def proponi(self, nuovo: str, regola: str, motivo: str, sicura: bool, riga: int | None = None) -> bool:
        """Una correzione dal testo di oggi a `nuovo`. Se tocca piu' punti lontani diventa una correzione del file
        intero (cosi' non si applica mai a meta'). False se il codice nuovo non si legge."""
        from tcv.correzioni import da_testi

        if nuovo == self.testo:
            return False
        try:
            ast.parse(nuovo)
        except SyntaxError:
            self.nota(riga, tr("{regola}: la correzione romperebbe il file, da sistemare a mano", regola=regola))
            return False
        pezzi = da_testi(self.rel, self.testo, nuovo, regola, motivo, sicura=sicura)
        if any(_deciso(self.righe[i], regola) for p in pezzi if p.riga > 0
               for i in range(p.riga - 1, min(p.riga - 1 + max(p.righe, 1), len(self.righe)))):
            return False  # chi ha scritto il codice ha gia' deciso su quella riga (tcv: ignore, nosec, noqa)
        if len(pezzi) > 1:
            # due correzioni della stessa regola che aggiungono lo stesso import diventano una: separate, la
            # seconda non si potrebbe applicare dopo la prima (il file intero e' cambiato)
            for i, c in enumerate(self.out):
                if c.riga == 0 and c.regola == regola:
                    unito = _unisci(self.testo, c.dopo, nuovo)
                    if unito is not None and _si_legge(unito):
                        self.out[i] = self.Correzione(self.rel, 0, self.testo, unito, regola, c.motivo,
                                                      sicura=c.sicura and sicura)
                        return True
            pezzi = [self.Correzione(self.rel, 0, self.testo, nuovo, regola, motivo, sicura=sicura)]
        for p in pezzi:
            p.righe = max(p.righe, 1)
        self.out += pezzi
        return True


def _si_legge(testo: str) -> bool:
    try:
        ast.parse(testo)
    except SyntaxError:
        return False
    return True


def _unisci(base: str, a: str, b: str) -> str | None:
    """I cambi di `a` e di `b`, fatti tutti e due sul testo `base`, messi insieme; None se toccano le stesse righe.
    Un import che aggiungono tutti e due si scrive una volta sola, anche quando difflib l'ha unito a un cambio
    vicino."""
    righe = base.splitlines(keepends=True)

    def cambi(nuovo: str) -> list[tuple[int, int, tuple[str, ...]]]:
        nr = nuovo.splitlines(keepends=True)
        return [(i1, i2, tuple(nr[j1:j2])) for tag, i1, i2, j1, j2 in
                difflib.SequenceMatcher(None, righe, nr, autojunk=False).get_opcodes() if tag != "equal"]

    tutti = sorted(set(cambi(a)) | set(cambi(b)))

    def dentro_un_altro(p: tuple[int, int, tuple[str, ...]]) -> bool:
        i, _, nuove = p
        return any(q != p and len(q[2]) > len(nuove) and (q[0] == i and q[2][:len(nuove)] == nuove
                                                           or q[1] == i and q[2][-len(nuove):] == nuove)
                   for q in tutti)

    tenuti = [p for p in tutti if not (p[0] == p[1] and dentro_un_altro(p))]
    for (i1, i2, _), (k1, k2, _) in itertools.pairwise(tenuti):
        if k1 < i2 or i1 == i2 == k1 == k2:
            return None
    out = list(righe)
    for i1, i2, nuove in reversed(tenuti):
        out[i1:i2] = nuove
    return "".join(out)


# I codici delle regole (bandit, ruff, TCV) legate a ogni correzione: un noqa, nosec o tcv: ignore con uno di questi
# codici sulla riga la ferma; senza codici la ferma sempre.
_CODICI = {"confronto-non-costante": ("confronto-non-costante",), "tar-senza-filtro": ("B202", "S202"),
           "random-per-segreti": ("B311", "S311", "cripto-random-segreto"), "mktemp": ("B306", "S306"),
           "jinja2-autoescape": ("B701", "S701"), "cookie-insicuro": ("web-cookie",),
           "jwt-senza-firma": ("web-jwt-non-verificato",), "send-file-percorso": ("external-to-path",),
           "sql-concatenato": ("B608", "S608"), "debugger-dimenticato": ("T100",), "dataclass-mutabile": ("RUF008",),
           "lock-inutile": ("PLW2101",), "confronto-nan": ("PLW0177",), "numero-nan": ("numero-nan",)}
_DECISO = re.compile(r"(?:tcv:\s*ignore|#\s*nosec|#\s*noqa|eslint-disable-line)\b(?:\s*\[([^\]]*)\]|:?[ \t]*"
                     r"((?:[A-Za-z][\w-]*\d|[a-z]+(?:-[a-z]+)+)(?:[ \t]*,[ \t]*(?:[A-Za-z][\w-]*\d|[a-z]+(?:-[a-z]+)+))*))?",
                     re.IGNORECASE)


def _deciso(riga: str, regola: str) -> bool:
    """La riga dice gia' che il caso e' stato guardato: `tcv: ignore`, `# nosec`, `# noqa` (anche nella forma con
    i codici: allora conta solo se c'e' il codice della regola legata alla correzione, o il nome della correzione)."""
    for m in _DECISO.finditer(riga):
        codici = m.group(1) or m.group(2)
        if not codici:
            return True
        elenco = {c.strip().upper() for c in codici.split(",")}
        if elenco & {c.upper() for c in (*_CODICI.get(regola, ()), regola)}:
            return True
    return False


def _aggiungi_argomenti(f: _File, c: ast.Call, argomenti: str) -> tuple[int, int, str] | None:
    """Il cambio che aggiunge argomenti con nome in fondo a una chiamata: prima della parentesi chiusa, se la
    chiamata sta su una riga o finisce con `,` e `)` da sola."""
    chiusa = f.fine(c) - 1
    if f.testo[chiusa] != ")":
        return None
    dentro = f.testo[f.inizio(c):chiusa]
    if c.lineno == c.end_lineno:
        corpo = dentro.rstrip()
        sep = "" if corpo.endswith("(") else (" " if corpo.endswith(",") else ", ")
        a = f.inizio(c) + len(corpo)
        return a, chiusa, sep + argomenti
    riga_fine = f.righe[c.end_lineno - 1]  # type: ignore[operator]
    prec = f.righe[c.end_lineno - 2]  # type: ignore[operator]
    if riga_fine.strip().startswith(")") and prec.rstrip().endswith(","):
        ind = len(prec) - len(prec.lstrip())
        a = f.inizi[c.end_lineno - 1]  # type: ignore[operator]
        return a, a, " " * ind + argomenti + ",\n"
    return None


def _senza_kwargs(c: ast.Call) -> bool:
    return not any(k.arg is None for k in c.keywords) and not any(isinstance(a, ast.Starred) for a in c.args)


def _per_riga(risultati: list[dict], regola: str) -> list[int]:
    return sorted({int(r["line"]) for r in risultati if r.get("rule_id") == regola and r.get("line")})


# ===================================================================== 2. confronto a tempo costante
_MOTIVO_COSTANTE = N_("confronto-non-costante: == si ferma al primo carattere diverso, e dal tempo di risposta si "
                    "indovina la firma un carattere alla volta; compare_digest impiega sempre lo stesso tempo (i due "
                    "valori devono essere entrambi testi ASCII o entrambi bytes)")  # tradotto dove si usa
_CONTESTI_SENZA_PARENTESI = (ast.If, ast.While, ast.Assert, ast.Return, ast.Assign, ast.AnnAssign, ast.Expr,
                             ast.BoolOp, ast.IfExp, ast.keyword, ast.Call, ast.Lambda)


def _confronti_uguale(f: _File, riga: int) -> list[ast.Compare]:
    """I confronti `a == b` / `a != b` della riga, senza quelli con un numero, None o un booleano."""
    return [n for n in f.nodi if isinstance(n, ast.Compare) and n.lineno == riga
            and len(n.ops) == 1 and isinstance(n.ops[0], (ast.Eq, ast.NotEq))
            and not any(isinstance(x, ast.Constant) and not isinstance(x.value, (str, bytes))
                        for x in (n.left, n.comparators[0]))]


def _confronto_costante(f: _File, risultati: list[dict]) -> None:
    for riga in _per_riga(risultati, "confronto-non-costante"):
        candidati = _confronti_uguale(f, riga)
        if len(candidati) != 1:
            f.nota(riga, tr("confronto-non-costante: nessun confronto == da correggere sulla riga, da sistemare a mano")
                   if not candidati else tr("confronto-non-costante: piu' confronti sulla riga, da sistemare a mano"))
            continue
        n = candidati[0]
        nome = f.modulo("hmac") or f.modulo("secrets")
        funzione = f"{nome or 'hmac'}.compare_digest({f.src(n.left)}, {f.src(n.comparators[0])})"
        if isinstance(n.ops[0], ast.NotEq):
            funzione = "not " + funzione
            if not isinstance(f.padre(n), _CONTESTI_SENZA_PARENTESI):
                funzione = f"({funzione})"
        nuovo = f.sostituito([(f.inizio(n), f.fine(n), funzione)])
        if nome is None:
            nuovo = f.con_riga_in_cima("import hmac", nuovo)
        f.proponi(nuovo, "confronto-non-costante", tr(_MOTIVO_COSTANTE), sicura=False, riga=riga)


# ===================================================================== 3. archivi tar
_FILTRO_DAL = {(3, 8): 17, (3, 9): 17, (3, 10): 12, (3, 11): 4}


def _vincoli_pyproject(root: Path) -> list[str]:
    """requires-python e la python di Poetry scritti in pyproject.toml (testi vuoti se mancano)."""
    testi = []
    try:
        with open(root / "pyproject.toml", "rb") as fh:
            dati = tomllib.load(fh)
        testi.append(str((dati.get("project") or {}).get("requires-python") or ""))
        testi.append(str((((dati.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}).get("python") or ""))
    except (OSError, ValueError):
        pass
    return testi


def _vincolo_setup_cfg(root: Path) -> list[str]:
    """python_requires di setup.cfg (un testo vuoto se manca, niente se il file non si legge)."""
    try:
        cfg = (root / "setup.cfg").read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^\s*python_requires\s*=\s*(.+)$", cfg, re.MULTILINE)
        return [m.group(1) if m else ""]
    except OSError:
        return []


def _versione_dal_vincolo(testo: str) -> tuple[int, int, int] | None:
    m = re.search(r"(?:>=|~=|\^|==|>)\s*(\d+)\.(\d+)(?:\.(\d+))?", testo)
    if not m:
        return None
    v = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    if ">" in testo[:m.start() + 2] and ">=" not in testo[:m.start() + 2] and not m.group(3):
        v = (v[0], v[1] + 1, 0)  # >3.10 vuol dire 3.11 in poi (all'ingrosso)
    return v


def _versione_da_python_version(root: Path) -> tuple[int, int, int] | None:
    try:
        m = re.match(r"\s*(\d+)\.(\d+)(?:\.(\d+))?", (root / ".python-version").read_text(encoding="utf-8"))
        if m:
            return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    except OSError:
        pass
    return None


def versione_python_minima(root: Path) -> tuple[int, int, int] | None:
    """La versione di Python piu' vecchia che il progetto ammette (requires-python, python_requires,
    .python-version), o None se non si sa."""
    for testo in _vincoli_pyproject(root) + _vincolo_setup_cfg(root):
        v = _versione_dal_vincolo(testo)
        if v is not None:
            return v
    return _versione_da_python_version(root)


def filtro_disponibile(v: tuple[int, int, int] | None) -> bool | None:
    if v is None:
        return None
    if v[:2] >= (3, 12):
        return True
    patch = _FILTRO_DAL.get(v[:2])
    return patch is not None and v[2] >= patch


_APRE_TAR = ("tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open", "tarfile.TarFile.taropen")


def _apre_tar(f: _File, v: ast.AST | None) -> bool:
    return isinstance(v, ast.Call) and (py_completo(v.func, f.alias) or "") in _APRE_TAR


def _legami_tar(f: _File, n: ast.AST) -> list[tuple[str, bool]]:
    """I nomi che il nodo lega, ognuno con True se il valore e' un archivio tar appena aperto."""
    if isinstance(n, (ast.With, ast.AsyncWith)):
        return [(item.optional_vars.id, _apre_tar(f, item.context_expr)) for item in n.items
                if isinstance(item.optional_vars, ast.Name)]
    if isinstance(n, ast.Assign):
        return [(t.id, _apre_tar(f, n.value)) for t in n.targets if isinstance(t, ast.Name)]
    if isinstance(n, (ast.AnnAssign, ast.AugAssign)) and isinstance(n.target, ast.Name):
        return [(n.target.id, _apre_tar(f, n.value))]
    if isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.target, ast.Name):
        return [(n.target.id, False)]
    if isinstance(n, ast.arg):
        return [(n.arg, False)]
    return []


def _nomi_tarfile(f: _File) -> set[str]:
    """I nomi che nel file sono sempre un archivio tar aperto (with tarfile.open(...) as t, t = tarfile.open(...))."""
    legati: dict[str, list[bool]] = {}
    for n in f.nodi:
        for nome, tar in _legami_tar(f, n):
            legati.setdefault(nome, []).append(tar)
    return {nome for nome, vals in legati.items() if vals and all(vals)}


def _extractall_di_un_tar(f: _File, c: ast.Call, nomi: set[str]) -> bool:
    """`t.extractall(...)` su un nome che e' sempre un tar aperto, o su `tarfile.qualcosa(...)`."""
    if not (isinstance(c.func, ast.Attribute) and c.func.attr == "extractall"):
        return False
    ricevente = c.func.value
    return (isinstance(ricevente, ast.Name) and ricevente.id in nomi) or (
        isinstance(ricevente, ast.Call) and (py_completo(ricevente.func, f.alias) or "").startswith("tarfile."))


def _extractall_senza_scelte(c: ast.Call) -> bool:
    """Niente filter, members, secondo argomento o ** gia' scritti."""
    return py_kw(c, "filter") is None and py_kw(c, "members") is None and len(c.args) <= 1 and _senza_kwargs(c)


def _motivo_tar(versione: tuple[int, int, int] | None, disponibile: bool | None) -> str:
    motivo = tr("bandit B202: extractall scrive dove dicono i nomi nell'archivio, anche ../../ o un percorso "
                "assoluto, e segue i collegamenti; filter=\"data\" rifiuta questi casi")
    if disponibile is False:
        motivo += tr("; ATTENZIONE: il progetto ammette Python {versione}, e filter c'e' solo da 3.12 (o 3.8.17, "
                     "3.9.17, 3.10.12, 3.11.4): con versioni piu' vecchie extractall da' errore",
                     versione='.'.join(map(str, versione or ())))
    elif disponibile is None:
        motivo += tr("; versione di Python del progetto non dichiarata: filter c'e' da 3.12 (o 3.8.17, 3.9.17, "
                     "3.10.12, 3.11.4)")
    return motivo


def _tar(f: _File) -> None:
    nomi = _nomi_tarfile(f)
    versione = versione_python_minima(f.root)
    disponibile = filtro_disponibile(versione)
    for c, _nome in f.chiamate():
        if not _extractall_di_un_tar(f, c, nomi) or not _extractall_senza_scelte(c):
            continue
        cambio = _aggiungi_argomenti(f, c, 'filter="data"')
        if cambio is None:
            f.nota(c.lineno, tr("tar-senza-filtro: extractall su piu' righe, aggiungere filter=\"data\" a mano"))
            continue
        f.proponi(f.sostituito([cambio]), "tar-senza-filtro", _motivo_tar(versione, disponibile), sicura=False,
                  riga=c.lineno)


# ===================================================================== 4. sicurezza Python
_RANDOM = {"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "shuffle", "uniform",
           "randbytes"}


def _random_segreti(f: _File) -> None:
    # solo la parte di `crittografia` che guarda random (analizza_py guarderebbe anche cifrari e hash)
    from tcv.tools.crittografia import _random_py

    righe = {x.line for x in _random_py(f.rel, f.albero, f.alias) if x.rule_id == "cripto-random-segreto"}
    if not righe:
        return
    segreti = f.modulo("secrets")
    for c, nome in f.chiamate():
        if c.lineno not in righe or not nome.startswith("random.") or nome.split(".")[-1] not in _RANDOM:
            continue
        if not (isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name)):
            f.nota(c.lineno, tr("random-per-segreti: {nome} importato da random, usare secrets a mano",
                                   nome=nome.split('.')[-1]))
            continue
        metodo = c.func.attr
        if segreti and metodo in ("choice", "getrandbits"):
            nuovo_nome = f"{segreti}.{'choice' if metodo == 'choice' else 'randbits'}"
        else:
            nuovo_nome = f"{c.func.value.id}.SystemRandom().{metodo}"
        nuovo = f.sostituito([(f.inizio(c.func), f.fine(c.func), nuovo_nome)])
        f.proponi(nuovo, "random-per-segreti", tr("crittografia (cripto-random-segreto): i numeri di random si "
                  "prevedono da quelli gia' usciti, quindi il segreto si indovina; SystemRandom e secrets usano il "
                  "generatore del sistema operativo"), sicura=False, riga=c.lineno)


def _mktemp(f: _File) -> None:
    for c, nome in f.chiamate():
        if nome != "tempfile.mktemp":
            continue
        if not (isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name)):
            modulo = f.modulo("tempfile")
            if modulo is None:
                f.nota(c.lineno, tr("mktemp: importato da tempfile, sostituire a mano con NamedTemporaryFile(delete=False)"))
                continue
            prefisso = f"{modulo}."
        else:
            prefisso = f"{c.func.value.id}."
        if not _senza_kwargs(c) or len(c.args) > 3:
            continue
        argomenti = ["delete=False", *(f"{n}={f.src(a)}" for n, a in zip(("suffix", "prefix", "dir"), c.args,
                                                                            strict=False)),
                     *(f"{k.arg}={f.src(k.value)}" for k in c.keywords)]
        nuovo = f.sostituito([(f.inizio(c), f.fine(c), f"{prefisso}NamedTemporaryFile({', '.join(argomenti)}).name")])
        f.proponi(nuovo, "mktemp", tr("bandit B306: mktemp da' solo un nome, e prima che il programma crei il file un "
                  "altro puo' crearlo al suo posto (anche come collegamento a un file importante); NamedTemporaryFile "
                  "lo crea subito, vuoto"), sicura=False, riga=c.lineno)


def _jinja2(f: _File) -> None:
    for c, nome in f.chiamate():
        if nome not in ("jinja2.Environment", "jinja2.environment.Environment"):
            continue
        if py_kw(c, "autoescape") is not None:
            if isinstance(py_kw(c, "autoescape"), ast.Constant) and py_kw(c, "autoescape").value is False:  # type: ignore[union-attr]
                f.nota(c.lineno, tr("jinja2-autoescape: autoescape=False scritto apposta, da decidere a mano"))
            continue
        if not _senza_kwargs(c):
            continue
        modulo = f.modulo("jinja2")
        scelta = f.importato("jinja2.select_autoescape")
        if modulo:
            funzione = f"{modulo}.select_autoescape()"
        elif scelta:
            funzione = f"{scelta}()"
        else:
            funzione = "select_autoescape()"
        cambio = _aggiungi_argomenti(f, c, f"autoescape={funzione}")
        if cambio is None:
            f.nota(c.lineno, tr("jinja2-autoescape: Environment su piu' righe, aggiungere autoescape a mano"))
            continue
        nuovo = f.sostituito([cambio])
        if not modulo and not scelta:
            nuovo = f.con_nome_importato("jinja2", "select_autoescape", nuovo)  # type: ignore[assignment]
            if nuovo is None:
                f.nota(c.lineno, tr("jinja2-autoescape: import di jinja2 non riconosciuto, da sistemare a mano"))
                continue
        f.proponi(nuovo, "jinja2-autoescape", tr("bandit B701: senza autoescape un testo con <script> scritto da un "
                  "utente finisce nella pagina come codice (XSS); select_autoescape lo accende per i modelli HTML e "
                  "XML"), sicura=False, riga=c.lineno)


def _cookie(f: _File) -> None:
    from tcv.tools.web import _py_set_cookie

    for c, _nome in f.chiamate():
        if not (isinstance(c.func, ast.Attribute) and c.func.attr == "set_cookie"):
            continue
        trovati: list = []
        _py_set_cookie(f.rel, c, trovati)
        if not trovati:
            continue
        if not _senza_kwargs(c) or len(c.args) > 2:
            f.nota(c.lineno, tr("cookie-insicuro: argomenti per posizione o **, aggiungere secure/httponly a mano"))
            continue
        mancano = [arg for nome, arg in (("secure", "secure=True"), ("httponly", "httponly=True"),
                                         ("samesite", 'samesite="Lax"')) if py_kw(c, nome) is None]
        scritti_falsi = [nome for nome in ("secure", "httponly") if isinstance(py_kw(c, nome), ast.Constant)
                         and py_kw(c, nome).value is False]  # type: ignore[union-attr]
        if scritti_falsi:
            f.nota(c.lineno, tr("cookie-insicuro: {nomi}=False scritto apposta, da decidere a mano",
                                nomi=', '.join(scritti_falsi)))
        if not mancano:
            continue
        cambio = _aggiungi_argomenti(f, c, ", ".join(mancano))
        if cambio is None:
            f.nota(c.lineno, tr("cookie-insicuro: set_cookie su piu' righe, aggiungere a mano: ") + ", ".join(mancano))
            continue
        f.proponi(f.sostituito([cambio]), "cookie-insicuro", tr("web (web-cookie): senza HttpOnly uno script della "
                  "pagina legge il cookie di sessione, senza Secure viaggia anche su http; su un server di prova solo "
                  "http il cookie con Secure non parte"), sicura=False, riga=c.lineno)


def _falso(v: ast.AST | None) -> bool:
    return isinstance(v, ast.Constant) and v.value is False


def _opzioni_con_firma(d: ast.Dict) -> list[tuple[ast.expr | None, ast.expr]]:
    """Le voci di `options={...}` senza `"verify_signature": False` e `"verify": False`."""
    return [(kk, vv) for kk, vv in zip(d.keys, d.values, strict=True)
            if not (isinstance(kk, ast.Constant) and kk.value in ("verify_signature", "verify") and _falso(vv))]


def _argomenti_jwt_con_firma(f: _File, c: ast.Call) -> list[str]:
    """Gli argomenti di jwt.decode senza quelli che spengono la verifica della firma; vuoto se le opzioni hanno
    un ** (allora non si sa cosa contengono)."""
    argomenti = [f.src(a) for a in c.args]
    for k in c.keywords:
        if k.arg == "verify" and _falso(k.value):
            continue
        if k.arg == "options" and isinstance(k.value, ast.Dict):
            voci = _opzioni_con_firma(k.value)
            if any(kk is None for kk, _ in voci):
                return []
            if voci:
                argomenti.append("options={" + ", ".join(f"{f.src(kk)}: {f.src(vv)}" for kk, vv in voci) + "}")  # type: ignore[arg-type]
            continue
        argomenti.append(f"{k.arg}={f.src(k.value)}")
    return argomenti


def _jwt(f: _File) -> None:
    from tcv.tools.web import _JWT_PY, _py_jwt_senza_firma

    for c, nome in f.chiamate():
        if nome not in _JWT_PY or not nome.endswith("decode") or not _py_jwt_senza_firma(c):
            continue
        chiave = len(c.args) > 1 or py_kw(c, "key") is not None
        if not chiave or py_kw(c, "algorithms") is None:
            f.nota(c.lineno, tr("jwt-senza-firma: per verificare la firma servono la chiave e algorithms=[...], "
                             "da sistemare a mano"))
            continue
        if c.lineno != c.end_lineno or not _senza_kwargs(c):
            f.nota(c.lineno, tr("jwt-senza-firma: jwt.decode su piu' righe, togliere verify_signature: False a mano"))
            continue
        argomenti = _argomenti_jwt_con_firma(f, c)
        if not argomenti:
            continue
        nuovo = f.sostituito([(f.inizio(c), f.fine(c), f"{f.src(c.func)}({', '.join(argomenti)})")])
        f.proponi(nuovo, "jwt-senza-firma", tr("web (web-jwt-non-verificato): senza verificare la firma chiunque "
                  "scrive un token con i dati che vuole (un altro utente, admin) e viene accettato; i token falsi ora "
                  "vengono rifiutati"), sicura=False, riga=c.lineno)


def _e_fstring_cartella(arg: ast.AST) -> bool:
    """f"cartella/{nome}": un testo fisso che finisce con / e un valore senza !r ne' formato."""
    return isinstance(arg, ast.JoinedStr) and len(arg.values) == 2 and isinstance(arg.values[0], ast.Constant) \
        and isinstance(arg.values[1], ast.FormattedValue) and arg.values[1].conversion == -1 \
        and arg.values[1].format_spec is None and str(arg.values[0].value).endswith("/")


def _cartella_e_nome(f: _File, arg: ast.expr) -> tuple[str | None, ast.expr | None]:
    """(cartella, espressione del nome) da f"cartella/{nome}" o os.path.join("cartella", nome); (None, None) se il
    percorso non e' in una di queste forme."""
    if _e_fstring_cartella(arg):
        return str(arg.values[0].value).rstrip("/"), arg.values[1].value  # type: ignore[attr-defined]
    if isinstance(arg, ast.Call) and py_completo(arg.func, f.alias) == "os.path.join" and len(arg.args) == 2 \
            and isinstance(arg.args[0], ast.Constant) and isinstance(arg.args[0].value, str):
        return arg.args[0].value, arg.args[1]
    return None, None


def _chiamate_send_file(f: _File, righe: set[int], funzione: str) -> tuple[list[tuple[int, int, str]], int]:
    """I cambi `send_file(...)` -> `send_from_directory(...)` sulle righe segnalate e la prima riga cambiata."""
    cambi: list[tuple[int, int, str]] = []
    prima_riga = 0
    for c, nome in f.chiamate():
        if c.lineno not in righe or nome != "flask.send_file" or not c.args or not _senza_kwargs(c):
            continue
        cartella, dato = _cartella_e_nome(f, c.args[0])
        if not cartella or dato is None:
            f.nota(c.lineno, tr("send-file-percorso: percorso non nella forma \"cartella/{nome}\", usare "
                             "send_from_directory a mano"))
            continue
        resto = [f.src(a) for a in c.args[1:]] + [f"{k.arg}={f.src(k.value)}" for k in c.keywords]
        cambi.append((f.inizio(c), f.fine(c), f"{funzione}({', '.join([repr(cartella), f.src(dato), *resto])})"))
        prima_riga = min(prima_riga or c.lineno, c.lineno)
    return cambi, prima_riga


def _send_file(f: _File, risultati: list[dict]) -> None:
    righe = {int(r["line"]) for r in risultati if r.get("rule_id") == "external-to-path" and r.get("line")}
    flask = f.modulo("flask")
    funzione = f"{flask}.send_from_directory" if flask else (f.importato("flask.send_from_directory")
                                                             or "send_from_directory")
    cambi, prima_riga = _chiamate_send_file(f, righe, funzione)
    if not cambi:
        return
    # tutte le chiamate del file in una correzione: l'import serve una volta sola
    nuovo = f.sostituito(cambi)
    if not flask and not f.importato("flask.send_from_directory"):
        nuovo = f.con_nome_importato("flask", "send_from_directory", nuovo)  # type: ignore[assignment]
        if nuovo is None:
            f.nota(prima_riga, tr("send-file-percorso: import di flask non riconosciuto, da sistemare a mano"))
            return
    f.proponi(nuovo, "send-file-percorso", tr("flow (external-to-path): con un nome come ../../.env si scarica "
              "qualunque file del server; send_from_directory rifiuta i nomi che escono dalla cartella "
              "(risponde 404)"), sicura=False, riga=prima_riga)


def _certificato(f: _File) -> None:
    for c, nome in f.chiamate():
        v = py_kw(c, "verify")
        if nome.split(".")[0] in ("requests", "httpx") and isinstance(v, ast.Constant) and v.value is False:
            f.nota(c.lineno, tr("certificato-non-controllato (bandit B501): verify=False, il certificato del server non "
                             "si controlla; se e' un server locale voluto lascialo, altrimenti toglilo"))


# ===================================================================== 5. difetti che ruff vede ma non corregge
_DEBUGGER = {"breakpoint", "builtins.breakpoint", "pdb.set_trace", "ipdb.set_trace", "ipdb.sset_trace",
             "pudb.set_trace", "celery.contrib.rdb.set_trace", "debugpy.breakpoint"}
_MODULI_DEBUGGER = {"pdb", "ipdb", "pudb"}


_ISTRUZIONI_CON_BLOCCO = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.For, ast.While, ast.With,
                          ast.Try, ast.AsyncFor, ast.AsyncWith)


def _istruzioni_per_riga(f: _File) -> dict[int, list[ast.stmt]]:
    """Le istruzioni che toccano ogni riga (da 1)."""
    per_riga: dict[int, list[ast.stmt]] = {}
    for n in f.nodi:
        if isinstance(n, ast.stmt):
            for r in range(n.lineno, (n.end_lineno or n.lineno) + 1):
                per_riga.setdefault(r, []).append(n)
    return per_riga


def _conta_nomi(nodi) -> dict[str, int]:
    """Quante volte compare ogni nome (ast.Name) fra i nodi."""
    usi: dict[str, int] = {}
    for n in nodi:
        if isinstance(n, ast.Name):
            usi[n.id] = usi.get(n.id, 0) + 1
    return usi


def _divide_la_riga(n: ast.stmt, per_riga: dict[int, list[ast.stmt]]) -> bool:
    """Sulle righe dell'istruzione c'e' altro codice (non contano i blocchi che la contengono)."""
    r1, r2 = n.lineno, n.end_lineno or n.lineno
    sulla_riga = {id(s): s for r in range(r1, r2 + 1) for s in per_riga.get(r, [])
                  if not isinstance(s, _ISTRUZIONI_CON_BLOCCO)}
    return any(s is not n for s in sulla_riga.values())


def _chiamate_al_debugger(f: _File, per_riga: dict[int, list[ast.stmt]]) -> tuple[list[ast.stmt], int | None]:
    """Le istruzioni `breakpoint()` / `pdb.set_trace()` da togliere e la prima riga; nota per quelle che dividono
    la riga con altro codice."""
    tolte: list[ast.stmt] = []
    prima_riga = None
    for n in f.nodi:
        if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)):
            continue
        if (py_completo(n.value.func, f.alias) or "") not in _DEBUGGER:
            continue
        r1 = n.lineno
        if _divide_la_riga(n, per_riga):  # `import pdb; pdb.set_trace()` o altro codice sulla stessa riga: a mano
            f.nota(r1, tr("debugger-dimenticato: la chiamata divide la riga con altro codice, toglierla a mano"))
            continue
        tolte.append(n)
        prima_riga = min(prima_riga or r1, r1)
    return tolte, prima_riga


def _nome_importato(st: ast.Import) -> str:
    return st.names[0].asname or st.names[0].name


def _import_del_debugger_inutili(f: _File, per_riga: dict[int, list[ast.stmt]], tolte: list[ast.stmt]) -> list:
    """Gli `import pdb` (da soli sulla riga) che restano senza usi quando le chiamate se ne vanno."""
    usi = _conta_nomi(f.nodi)
    # gli usi del debugger che se ne vanno: `pdb.set_trace()` usa il nome pdb una volta
    via = _conta_nomi(x for n in tolte for x in ast.walk(n))
    return [st for st in f.albero.body if isinstance(st, ast.Import) and len(st.names) == 1
            and st.names[0].name in _MODULI_DEBUGGER and st.lineno == st.end_lineno
            and len(per_riga.get(st.lineno, [])) == 1
            and usi.get(_nome_importato(st), 0) == via.get(_nome_importato(st), 0)]


def _cambio_che_toglie(f: _File, n: ast.stmt, via_tutte: set[int]) -> tuple[int, int, str]:
    """Il cambio che toglie le righe dell'istruzione; `pass` al posto della prima tolta di un blocco che
    resterebbe vuoto."""
    r1, r2 = n.lineno, n.end_lineno or n.lineno
    padre = f.padre(n)
    blocco = next((getattr(padre, campo) for campo in ("body", "orelse", "finalbody")
                   if isinstance(getattr(padre, campo, None), list) and n in getattr(padre, campo)), None)
    ind = re.match(r"\s*", f.righe[r1 - 1]).group(0)  # type: ignore[union-attr]
    primo_tolto = blocco is not None and next(s for s in blocco if id(s) in via_tutte) is n
    vuoto = blocco is not None and not isinstance(padre, ast.Module) and all(id(s) in via_tutte for s in blocco)
    return f.inizi[r1 - 1], f.inizi[r2], f"{ind}pass\n" if vuoto and primo_tolto else ""


def _debugger(f: _File) -> None:
    """Tutte le chiamate al debugger del file in una correzione sola; l'import del debugger che resta senza usi
    se ne va con loro (se no ruff segnalerebbe un import inutile)."""
    per_riga = _istruzioni_per_riga(f)
    tolte, prima_riga = _chiamate_al_debugger(f, per_riga)
    if not tolte:
        return
    import_inutili = _import_del_debugger_inutili(f, per_riga, tolte)
    via_tutte = {id(x) for x in [*tolte, *import_inutili]}
    cambi = [_cambio_che_toglie(f, n, via_tutte) for n in [*tolte, *import_inutili]]
    nomi = sorted({(py_completo(n.value.func, f.alias) or "").split(".")[-1] + "()" for n in tolte})  # type: ignore[attr-defined]
    f.proponi(f.sostituito(cambi), "debugger-dimenticato",
              tr("ruff T100: {nomi} ferma il programma ad aspettare chi lo guida da tastiera (un servizio o "
                 "un programma senza console resta bloccato)", nomi=', '.join(nomi)), sicura=True, riga=prima_riga)


def _e_dataclass(f: _File, classe: ast.ClassDef) -> bool:
    for d in classe.decorator_list:
        nome = py_completo(d.func if isinstance(d, ast.Call) else d, f.alias) or ""
        if nome == "dataclasses.dataclass":
            return True
    return False


_MUTABILI = {ast.List: "list", ast.Dict: "dict", ast.Set: "set"}


def _fabbrica(f: _File, v: ast.expr) -> str | None:
    """Cosa scrivere in default_factory per il valore `v` ([], {}, {1}, list()...), o None se non e' mutabile."""
    if type(v) in _MUTABILI:
        pieno = bool(getattr(v, "elts", None) or getattr(v, "keys", None))
        return f"lambda: {f.src(v)}" if pieno else _MUTABILI[type(v)]  # type: ignore[index]
    if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in ("list", "dict", "set") \
            and not v.args and not v.keywords:
        return v.func.id
    return None


def _valori_mutabili(f: _File, classe: ast.ClassDef) -> list[tuple[ast.expr, str]]:
    """I valori predefiniti mutabili dei campi della dataclass, ognuno con la sua fabbrica."""
    cambi = []
    for st in classe.body:
        if not isinstance(st, ast.AnnAssign) or st.value is None or "ClassVar" in f.src(st.annotation) \
                or "InitVar" in f.src(st.annotation):  # un InitVar non accetta default_factory
            continue
        fabbrica = _fabbrica(f, st.value)
        if fabbrica:
            cambi.append((st.value, fabbrica))
    return cambi


def _dataclass(f: _File) -> None:
    for classe in f.nodi:
        if not isinstance(classe, ast.ClassDef) or not _e_dataclass(f, classe):
            continue
        cambi = _valori_mutabili(f, classe)
        if not cambi:
            continue
        campo = f.importato("dataclasses.field")
        modulo = f.modulo("dataclasses")
        nome_field = campo or (f"{modulo}.field" if modulo else "field")
        nuovo = f.sostituito([(f.inizio(v), f.fine(v), f"{nome_field}(default_factory={fab})") for v, fab in cambi])
        if not campo and not modulo:
            nuovo = f.con_nome_importato("dataclasses", "field", nuovo)  # type: ignore[assignment]
            if nuovo is None:
                f.nota(classe.lineno, tr("dataclass-mutabile: import di dataclasses non riconosciuto, da sistemare a mano"))
                continue
        f.proponi(nuovo, "dataclass-mutabile", tr("ruff RUF008: un elenco o un dizionario come valore predefinito di "
                  "una dataclass sarebbe uno solo per tutti gli oggetti (Python lo rifiuta del tutto); "
                  "default_factory ne crea uno nuovo per ogni oggetto"), sicura=True, riga=classe.lineno)


def _lock_nuovo(f: _File, c: ast.expr) -> bool:
    """`threading.Lock()` o `threading.RLock()` senza argomenti."""
    return isinstance(c, ast.Call) and py_completo(c.func, f.alias) in ("threading.Lock", "threading.RLock") \
        and not c.args and not c.keywords


def _importato_in_cima(f: _File, locale: str) -> bool:
    """`locale` e' un nome importato con from a livello di modulo."""
    return any(isinstance(s, ast.ImportFrom) and any((a.asname or a.name) == locale for a in s.names)
               for s in f.albero.body)


def _nome_del_lock(f: _File, n: ast.AST, usati: set[str]) -> str:
    """Un nome libero per il lock a livello di modulo: `_lock_<funzione>` (o `_lock_modulo`), con un numero se
    e' gia' usato; il nome scelto diventa usato."""
    funzione = next((p.name for p in _antenati(f, n) if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef))),
                    "modulo")
    base = re.sub(r"\W", "_", f"_lock_{funzione}")
    nome_lock, k = base, 2
    while nome_lock in usati:
        nome_lock, k = f"{base}_{k}", k + 1
    usati.add(nome_lock)
    return nome_lock


def _lock(f: _File) -> None:
    cambi = []
    righe_nuove = []
    usati = {n.id for n in f.nodi if isinstance(n, ast.Name)}
    for n in f.nodi:
        if not isinstance(n, (ast.With, ast.AsyncWith)):
            continue
        for item in n.items:
            c = item.context_expr
            if not _lock_nuovo(f, c):
                continue
            locale = f.src(c.func)  # type: ignore[attr-defined]
            if "." not in locale and not _importato_in_cima(f, locale):
                f.nota(n.lineno, tr("lock-inutile: Lock importato dentro una funzione, da sistemare a mano"))
                continue
            nome_lock = _nome_del_lock(f, n, usati)
            cambi.append((f.inizio(c), f.fine(c), nome_lock))
            righe_nuove.append(f"{nome_lock} = {locale}()  # "
                               + tr("uno solo per tutte le chiamate: cosi' protegge davvero"))
    if not cambi:
        return
    nuovo = f.sostituito(cambi)
    for riga in reversed(righe_nuove):
        nuovo = f.con_riga_in_cima(riga, nuovo)
    f.proponi(nuovo, "lock-inutile", tr("ruff PLW2101: un lock creato dentro il with e' nuovo a ogni chiamata, quindi "
              "nessuno lo aspetta e non protegge niente; creato una volta sola a livello di modulo le chiamate si "
              "mettono in fila"), sicura=False)


def _antenati(f: _File, n: ast.AST):
    p = f.padre(n)
    while p is not None:
        yield p
        p = f.padre(p)


def _nan(f: _File, x: ast.AST) -> str | None:
    """Il modulo da cui prendere isnan se x e' NaN (np.nan, math.nan, float("nan")), o None."""
    nome = py_completo(x, f.alias) if isinstance(x, (ast.Attribute, ast.Name)) else None
    if nome in ("numpy.nan", "numpy.NaN", "math.nan"):
        return f.src(x).rsplit(".", 1)[0] if isinstance(x, ast.Attribute) else None
    if isinstance(x, ast.Call) and isinstance(x.func, ast.Name) and x.func.id == "float" and len(x.args) == 1 \
            and isinstance(x.args[0], ast.Constant) and str(x.args[0].value).strip().lower() == "nan":
        return f.modulo("math") or ""
    return None


def _confronto_nan(f: _File) -> None:
    for n in f.nodi:
        if not (isinstance(n, ast.Compare) and len(n.ops) == 1 and isinstance(n.ops[0], (ast.Eq, ast.NotEq))):
            continue
        a, b = n.left, n.comparators[0]
        modulo, valore = (_nan(f, b), a) if _nan(f, b) is not None else (_nan(f, a), b)
        if modulo is None or _nan(f, valore) is not None:
            continue
        funzione = f"{modulo or 'math'}.isnan({f.src(valore)})"
        if isinstance(n.ops[0], ast.NotEq):
            funzione = "not " + funzione
            if not isinstance(f.padre(n), _CONTESTI_SENZA_PARENTESI):
                funzione = f"({funzione})"
        nuovo = f.sostituito([(f.inizio(n), f.fine(n), funzione)])
        if modulo == "":
            nuovo = f.con_riga_in_cima("import math", nuovo)
        f.proponi(nuovo, "confronto-nan", tr("ruff PLW0177: NaN non e' uguale a niente, nemmeno a se stesso, quindi "
                  "il confronto con == e' sempre falso; isnan riconosce davvero i NaN"), sicura=False, riga=n.lineno)


# ===================================================================== 6. SQL parametrizzato
_SQL = re.compile(r"^\s*(?:select|insert|update|delete|with|replace)\b", re.IGNORECASE)
_DRIVER_PUNTO = {"sqlite3": "?", "psycopg2": "%s", "psycopg": "%s", "pymysql": "%s", "MySQLdb": "%s",
                 "mysql": "%s", "mysql.connector": "%s"}


def _pezzi_fstring(arg: ast.JoinedStr) -> list[str | ast.expr] | None:
    """f"...{x}...": i testi e i valori, o None se un valore ha !r o un formato."""
    out: list[str | ast.expr] = []
    for v in arg.values:
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            out.append(v.value)
            continue
        if not (isinstance(v, ast.FormattedValue) and v.conversion == -1 and v.format_spec is None):
            return None
        out.append(v.value)
    return out


def _pezzi_somma(f: _File, arg: ast.BinOp) -> list[str | ast.expr] | None:
    sinistra, destra = _pezzi_sql(f, arg.left), _pezzi_sql(f, arg.right)
    return sinistra + destra if sinistra is not None and destra is not None else None


def _e_percento_su_testo(arg: ast.AST) -> bool:
    return isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod) and isinstance(arg.left, ast.Constant) \
        and isinstance(arg.left.value, str)


def _pezzi_percento(arg: ast.BinOp) -> list[str | ast.expr] | None:
    """"... %s ..." % (x, ...): i testi e i valori, o None se i %s non sono quanti i valori o c'e' un altro %."""
    valori = arg.right.elts if isinstance(arg.right, ast.Tuple) else [arg.right]
    testi = re.split(r"%s", arg.left.value)  # type: ignore[attr-defined]
    if len(testi) - 1 != len(valori) or "%" in "".join(testi).replace("%%", ""):
        return None
    out: list[str | ast.expr] = []
    for i, t in enumerate(testi):
        out.append(t.replace("%%", "%"))
        if i < len(valori):
            out.append(valori[i])
    return out


def _pezzi_sql(f: _File, arg: ast.AST) -> list[str | ast.expr] | None:
    """La query come pezzi: testi fissi ed espressioni, o None se non si ricostruisce con certezza."""
    if isinstance(arg, ast.JoinedStr):
        return _pezzi_fstring(arg)
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        return _pezzi_somma(f, arg)
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return [arg.value]
    if _e_percento_su_testo(arg):
        return _pezzi_percento(arg)  # type: ignore[arg-type]
    if isinstance(arg, ast.expr):
        return [arg]
    return None


def _query_con_segnaposti(pezzi: list[str | ast.expr], segno) -> tuple[str, list[ast.expr]] | None:
    """La query con un segnaposto al posto di ogni valore '...' e i valori, o None se un valore non sta da solo
    tra apici (allora potrebbe essere il nome di una tabella o un pezzo di query)."""
    testo, valori = "", list[ast.expr]()
    for i, p in enumerate(pezzi):
        if isinstance(p, str):
            testo += p
            continue
        dopo = pezzi[i + 1] if i + 1 < len(pezzi) else ""
        if not (testo.endswith("'") and isinstance(dopo, str) and dopo.startswith("'")) \
                or testo[:-1].count("'") % 2 or testo[-2:-1].isalnum() or testo[-2:-1] == "'":
            return None
        testo = testo[:-1] + segno(p, len(valori))
        valori.append(p)
        pezzi[i + 1] = dopo[1:]
    return (testo, valori) if valori else None


_TEXT_SQLALCHEMY = ("sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text")


def _driver_sql(f: _File) -> set[str]:
    """I segnaposti dei driver di database importati nel file (`?`, `%s`)."""
    return {segno for mod, segno in _DRIVER_PUNTO.items() if mod in f.alias.values()
            or any(v.startswith(mod + ".") for v in f.alias.values())}


def _argomento_execute(c: ast.Call) -> ast.expr | None:
    """L'unico argomento di `x.execute(query)` (senza parametri ne' argomenti con nome), o None."""
    if not (isinstance(c.func, ast.Attribute) and c.func.attr == "execute") or len(c.args) != 1 or c.keywords:
        return None
    return c.args[0]


def _sorgente_della_query(f: _File, arg: ast.expr) -> tuple[bool, ast.Call | None, ast.expr | None]:
    """(e' un text() di SQLAlchemy, la chiamata a text, l'espressione della query); la query e' None se e' un
    testo fisso o text() non ha un solo argomento."""
    testo_sql = isinstance(arg, ast.Call) and (py_completo(arg.func, f.alias) or "") in _TEXT_SQLALCHEMY
    chiamata_text = arg if isinstance(arg, ast.Call) and testo_sql else None
    sorgente = chiamata_text.args[0] if chiamata_text is not None and len(chiamata_text.args) == 1 else arg
    if isinstance(sorgente, ast.Constant) or (chiamata_text is not None and len(chiamata_text.args) != 1):
        return testo_sql, chiamata_text, None
    return testo_sql, chiamata_text, sorgente


def _pezzi_da_parametrizzare(f: _File, sorgente: ast.expr) -> list[str | ast.expr] | None:
    """I pezzi di una query SQL che comincia con un testo fisso e ha almeno un valore incollato, o None."""
    pezzi = _pezzi_sql(f, sorgente)
    if not pezzi or not any(not isinstance(p, str) for p in pezzi):
        return None
    primo = next((p for p in pezzi if isinstance(p, str)), "")
    if not isinstance(pezzi[0], str) or not _SQL.match(primo):
        return None
    return pezzi


def _segno_con_nome():
    """Segnaposti `:nome` di SQLAlchemy: il nome della variabile, o p1, p2...; un numero in coda se e' ripetuto."""
    usati: set[str] = set()

    def segno(espr, i):
        base = espr.id if isinstance(espr, ast.Name) else f"p{i + 1}"
        nome_p, k = base, 2
        while nome_p in usati:
            nome_p, k = f"{base}{k}", k + 1
        usati.add(nome_p)
        return f":{nome_p}"
    return segno


def _segno_sql(f: _File, c: ast.Call, testo_sql: bool, driver: set[str]):
    """La funzione (espressione, indice) -> segnaposto, o None con una nota se il driver non e' uno solo."""
    if testo_sql:
        return _segno_con_nome()
    if len(driver) == 1:
        unico = next(iter(driver))
        return lambda espr, i: unico
    f.nota(c.lineno, tr("sql-concatenato: driver del database non riconosciuto, usare i parametri a mano") if not driver
           else tr("sql-concatenato: piu' driver nel file, usare i parametri a mano"))
    return None


def _argomenti_parametrizzati(f: _File, query: str, valori: list[ast.expr], testo_sql: bool,
                              chiamata_text: ast.Call | None) -> tuple[str, str]:
    """(la query scritta come letterale, eventualmente dentro text(), i parametri) da mettere in execute."""
    letterale = '"' + query.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'
    if testo_sql:
        nomi = re.findall(r":(\w+)", query)
        parametri = "{" + ", ".join(f'"{n}": {f.src(v)}' for n, v in zip(nomi, valori, strict=True)) + "}"
        nuova_arg = f"{f.src(chiamata_text.func)}({letterale})" if chiamata_text is not None else letterale
    else:
        parametri = "(" + ", ".join(f.src(v) for v in valori) + ("," if len(valori) == 1 else "") + ")"
        nuova_arg = letterale
    return nuova_arg, parametri


def _sql(f: _File) -> None:
    driver = _driver_sql(f)
    for c, _nome in f.chiamate():
        arg = _argomento_execute(c)
        if arg is None:
            continue
        testo_sql, chiamata_text, sorgente = _sorgente_della_query(f, arg)
        if sorgente is None:
            continue
        pezzi = _pezzi_da_parametrizzare(f, sorgente)
        if pezzi is None:
            continue
        segno = _segno_sql(f, c, testo_sql, driver)
        if segno is None:
            continue
        risultato = _query_con_segnaposti(list(pezzi), segno)
        if risultato is None:
            f.nota(c.lineno, tr("sql-concatenato (bandit B608): un pezzo della query non e' un valore tra apici (nome "
                             "di tabella o di colonna?), lasciato com'e'"))
            continue
        query, valori = risultato
        if not testo_sql and segno(None, 0) == "%s" and "%" in query.replace("%s", ""):
            f.nota(c.lineno, tr("sql-concatenato: la query contiene %, usare i parametri a mano"))
            continue
        nuova_arg, parametri = _argomenti_parametrizzati(f, query, valori, testo_sql, chiamata_text)
        nuovo = f.sostituito([(f.inizio(arg), f.fine(arg), f"{nuova_arg}, {parametri}")])
        f.proponi(nuovo, "sql-concatenato", tr("bandit B608: un valore incollato nella query con un apice dentro (O'Brien, "
                  "o ' OR '1'='1) cambia la query; con i segnaposti il database lo riceve a parte, sempre come valore "
                  "(un valore None diventa NULL, non il testo 'None')"), sicura=False, riga=c.lineno)


# ===================================================================== 7. NaN e infinito dai dati esterni
def _pydantic_1(root: Path) -> bool:
    """Il progetto fissa Pydantic 1 (nei requisiti o nel lockfile)."""
    for nome in ("pyproject.toml", "requirements.txt", "requirements.in", "setup.cfg", "setup.py", "poetry.lock",
                 "uv.lock", "Pipfile", "Pipfile.lock"):
        try:
            testo = (root / nome).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(r"pydantic['\"]?\s*(?:\[[^\]]*\])?\s*(?:==|~=|<=?|\^)\s*['\"]?1\.", testo, re.IGNORECASE) or \
                re.search(r'name\s*=\s*"pydantic"\s*\n\s*version\s*=\s*"1\.', testo):
            return True
    return False


def _e_campo_di_basemodel(f: _File, stmt: ast.stmt | None) -> bool:
    """`nome: tipo [= ...]` dentro una classe che deriva da BaseModel."""
    classe = next((p for p in _antenati(f, stmt) if isinstance(p, ast.ClassDef)), None) if stmt else None
    return isinstance(stmt, ast.AnnAssign) and classe is not None and isinstance(stmt.target, ast.Name) \
        and any((py_completo(b, f.alias) or "").endswith("BaseModel") for b in classe.bases)


def _e_float_di_un_valore(v: ast.expr) -> bool:
    """`float(x)` con un argomento solo."""
    return isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id == "float" and len(v.args) == 1


def _e_float_su_una_riga(f: _File, stmt: ast.stmt | None, riga: int) -> bool:
    """`nome = float(x)` che finisce la riga con la parentesi (niente `;` o altro dopo)."""
    return isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) \
        and _e_float_di_un_valore(stmt.value) and isinstance(f.padre(stmt), ast.AST) \
        and f.righe[(stmt.end_lineno or riga) - 1].rstrip().endswith(")") \
        and not f.righe[(stmt.end_lineno or riga) - 1].rstrip().endswith(";")


def _controllo_isfinite(f: _File, stmt: ast.Assign, riga: int) -> None:
    """Il controllo `if not math.isfinite(nome): raise ValueError(...)` subito dopo `nome = float(x)`."""
    nome = stmt.targets[0].id  # type: ignore[attr-defined]
    ind = re.match(r"\s*", f.righe[riga - 1]).group(0)  # type: ignore[union-attr]
    passo = "\t" if ind.startswith("\t") else "    "
    math = f.modulo("math")
    controllo = (f"{ind}if not {math or 'math'}.isfinite({nome}):\n"
                 f"{ind}{passo}raise ValueError(f\"numero non valido: {{{nome}!r}}\")\n")
    a = f.inizi[stmt.end_lineno or riga]
    nuovo = f.testo[:a] + controllo + f.testo[a:]
    if math is None:
        nuovo = f.con_riga_in_cima("import math", nuovo)
    f.proponi(nuovo, "numero-nan", tr("numero-nan: float() accetta anche \"nan\" e \"inf\", che passano tutti i "
              "controlli (nan > 0 e nan < 0 sono entrambi falsi) e rovinano i calcoli; ora si rifiutano"),
              sicura=False, riga=riga)


def _numero_nan(f: _File, risultati: list[dict]) -> None:
    for riga in _per_riga(risultati, "numero-nan"):
        stmt = next((n for n in f.nodi if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.lineno == riga),
                    None)
        if _e_campo_di_basemodel(f, stmt):
            _campo_pydantic(f, stmt, riga)  # type: ignore[arg-type]
            continue
        if _e_float_su_una_riga(f, stmt, riga):
            _controllo_isfinite(f, stmt, riga)  # type: ignore[arg-type]
            continue
        f.nota(riga, tr("numero-nan: non e' un `nome = float(...)` su una riga ne' un campo float di Pydantic, "
                     "aggiungere a mano il controllo con math.isfinite"))


_TIPI_FLOAT = ("float", "Optional[float]", "float|None", "None|float", "typing.Optional[float]")


def _nome_da_pydantic(f: _File, nome: str) -> str | None:
    """Il nome locale di pydantic.<nome> (importato con from, o pydantic.<nome>), o None se non c'e'."""
    return f.importato(f"pydantic.{nome}") or (f"{f.modulo('pydantic')}.{nome}" if f.modulo("pydantic") else None)


def _confloat_pydantic_1(f: _File, stmt: ast.AnnAssign, riga: int, tipo: str) -> tuple[str, str, str | None] | None:
    """(testo nuovo, nome di confloat, nome da importare) per Pydantic 1, o None con una nota."""
    if tipo != "float" or stmt.value is not None and isinstance(stmt.value, ast.Call):
        f.nota(riga, tr("numero-nan: con Pydantic 1 usare confloat(allow_inf_nan=False) a mano"))
        return None
    nome = _nome_da_pydantic(f, "confloat")
    da_importare = "confloat" if nome is None else None
    nome = nome or "confloat"
    nuovo = f.sostituito([(f.inizio(stmt.annotation), f.fine(stmt.annotation), f"{nome}(allow_inf_nan=False)")])
    return nuovo, nome, da_importare


def _field_pydantic_2(f: _File, stmt: ast.AnnAssign, riga: int) -> tuple[str, str, str | None] | None:
    """(testo nuovo, nome di Field, nome da importare) per Pydantic 2, o None (con una nota se va fatto a mano)."""
    nome = _nome_da_pydantic(f, "Field")
    da_importare = "Field" if nome is None else None
    nome = nome or "Field"
    v = stmt.value
    if isinstance(v, ast.Call) and (py_completo(v.func, f.alias) or "") == "pydantic.Field":
        if py_kw(v, "allow_inf_nan") is not None:
            return None
        cambio = _aggiungi_argomenti(f, v, "allow_inf_nan=False")
        if cambio is None:
            f.nota(riga, tr("numero-nan: Field su piu' righe, aggiungere allow_inf_nan=False a mano"))
            return None
        return f.sostituito([cambio]), nome, None  # Field c'e' gia', con il suo nome
    if v is None:
        fine = f.fine(stmt.annotation)
        return f.testo[:fine] + f" = {nome}(allow_inf_nan=False)" + f.testo[fine:], nome, da_importare
    return f.sostituito([(f.inizio(v), f.fine(v), f"{nome}({f.src(v)}, allow_inf_nan=False)")]), nome, da_importare


def _campo_pydantic(f: _File, stmt: ast.AnnAssign, riga: int) -> None:
    tipo = f.src(stmt.annotation).replace(" ", "")
    if tipo not in _TIPI_FLOAT:
        f.nota(riga, tr("numero-nan: campo di tipo {tipo}, aggiungere allow_inf_nan=False a mano", tipo=tipo))
        return
    pronto = _confloat_pydantic_1(f, stmt, riga, tipo) if _pydantic_1(f.root) else _field_pydantic_2(f, stmt, riga)
    if pronto is None:
        return
    nuovo, nome, da_importare = pronto
    if da_importare:
        nuovo = f.con_nome_importato("pydantic", da_importare, nuovo)  # type: ignore[assignment]
        if nuovo is None:
            f.nota(riga, tr("numero-nan: import di pydantic non riconosciuto, da sistemare a mano"))
            return
    f.proponi(nuovo, "numero-nan", "numero-nan: un campo float accetta anche nan e inf dal JSON, che passano tutti i "
              "controlli e rovinano i calcoli; allow_inf_nan=False li rifiuta con un errore di validazione"
              + (" (confloat con allow_inf_nan serve Pydantic 1.10 o successiva)" if da_importare == "confloat"
                 or "confloat" in nome else ""), sicura=False, riga=riga)


# ===================================================================== punto d'ingresso
_VERIFY = re.compile(r"\bverify\s*=\s*False\b")
_LOCK = re.compile(r"\bR?Lock\s*\(")
_NAN = re.compile(r"\bnan\b", re.IGNORECASE)  # np.nan, math.nan, float("nan"), "NaN"; non "finanza"


def _segnalata(regola: str):
    return lambda testo, risultati: any(r.get("rule_id") == regola for r in risultati)


# regola -> (parole che il file deve contenere perche' valga la pena leggerlo, correzione). Le parole sono un filtro
# veloce prima di ast.parse: la maggior parte dei file non ne contiene nessuna.
_PASSI = (
    ("confronto-non-costante", _segnalata("confronto-non-costante"), lambda f, r: _confronto_costante(f, r)),
    ("tar-senza-filtro", lambda t, r: "extractall" in t, lambda f, r: _tar(f)),
    ("random-per-segreti", lambda t, r: "random" in t, lambda f, r: _random_segreti(f)),
    ("mktemp", lambda t, r: "mktemp" in t, lambda f, r: _mktemp(f)),
    ("jinja2-autoescape", lambda t, r: "jinja2" in t and "Environment" in t, lambda f, r: _jinja2(f)),
    ("cookie-insicuro", lambda t, r: "set_cookie" in t, lambda f, r: _cookie(f)),
    ("jwt-senza-firma", lambda t, r: "jwt" in t and "decode" in t, lambda f, r: _jwt(f)),
    ("send-file-percorso", lambda t, r: "send_file" in t and any(x.get("rule_id") == "external-to-path" for x in r),
     lambda f, r: _send_file(f, r)),
    ("certificato-non-controllato", lambda t, r: _VERIFY.search(t) is not None, lambda f, r: _certificato(f)),
    ("debugger-dimenticato", lambda t, r: "breakpoint" in t or "set_trace" in t, lambda f, r: _debugger(f)),
    ("dataclass-mutabile", lambda t, r: "dataclass" in t, lambda f, r: _dataclass(f)),
    ("lock-inutile", lambda t, r: _LOCK.search(t) is not None, lambda f, r: _lock(f)),
    ("confronto-nan", lambda t, r: _NAN.search(t) is not None, lambda f, r: _confronto_nan(f)),
    ("sql-concatenato", lambda t, r: "execute" in t, lambda f, r: _sql(f)),
    ("numero-nan", _segnalata("numero-nan"), lambda f, r: _numero_nan(f, r)),
)


def python(root: Path, rel: str, testo: str, Correzione, note: list[str], vuole, risultati: list[dict]) -> list:
    """Le correzioni del file Python `rel` (testo di oggi `testo`). `risultati` sono i risultati attivi
    dell'ultima scansione su questo file (dict del report: tool, rule_id, line, ...), vuoti senza scansione."""
    passi = [(regola, passo) for regola, serve, passo in _PASSI if vuole(regola) and serve(testo, risultati)]
    if not passi:
        return []
    try:
        f = _File(root, rel, testo, Correzione, note)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    for regola, passo in passi:
        try:
            passo(f, risultati)
        except (ValueError, IndexError, KeyError, AttributeError, TypeError, RecursionError) as exc:
            # un caso che la correzione non conosce non deve fermare `tcv fix` sugli altri file
            f.nota(None, tr("{regola}: caso non previsto ({errore}), da guardare a mano", regola=regola,
                            errore=exc.__class__.__name__))
    return f.out


# ===================================================================== JavaScript / TypeScript
_OPERANDO = r"[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*|\[(?:'[^'\n]*'|\"[^\"\n]*\"|[\w$.]+)\])*"
_UGUALE_JS = re.compile(rf"(?<![\w$.\])])({_OPERANDO})\s*(===|!==|==|!=)\s*({_OPERANDO})(?![\w$(\[.])")
_CRYPTO_NOME = [
    re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"](?:node:)?crypto['\"]\s*\)"),
    re.compile(r"import\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+['\"](?:node:)?crypto['\"]"),
    re.compile(r"import\s+([A-Za-z_$][\w$]*)\s*(?:,\s*\{[^}]*\})?\s+from\s+['\"](?:node:)?crypto['\"]"),
]
_CRYPTO_SAFE = re.compile(r"(?:\{[^}]*\btimingSafeEqual\b[^}]*\}\s*=\s*require\(\s*['\"](?:node:)?crypto['\"]"
                          r"|import\s*\{[^}]*\btimingSafeEqual\b[^}]*\}\s*from\s*['\"](?:node:)?crypto['\"])")


_COSTANTI_JS = ("null", "undefined", "true", "false")


def _timing_safe_equal(normale: str) -> str | None:
    """Come si chiama timingSafeEqual nel file (`timingSafeEqual` o `crypto.timingSafeEqual`), o None se il file
    non usa il modulo crypto di Node."""
    return "timingSafeEqual" if _CRYPTO_SAFE.search(normale) else next(
        (f"{m.group(1)}.timingSafeEqual" for p in _CRYPTO_NOME if (m := p.search(normale))), None)


def _riga_js_decisa(righe: list[str], riga: int) -> bool:
    """La riga (o un eslint-disable-next-line sopra) dice gia' che il confronto e' stato guardato."""
    sopra = righe[riga - 2] if riga > 1 else ""
    return _deciso(righe[riga - 1], "confronto-non-costante") or "eslint-disable-next-line" in sopra and _deciso(
        sopra.replace("eslint-disable-next-line", "eslint-disable-line"), "confronto-non-costante")


def _riga_js_con_timing_safe(testo_riga: str, funzione: str) -> tuple[str | None, bool]:
    """(la riga con timingSafeEqual al posto del confronto, da fare a mano): la riga e' None se il confronto e'
    con null, undefined, true o false (niente da correggere) o se va fatto a mano (piu' confronti sulla riga)."""
    trovati = list(_UGUALE_JS.finditer(testo_riga))
    operatori = re.findall(r"[=!]==?(?![=>])", re.sub(r"[<>]=|=>", "", testo_riga))
    if len(trovati) != 1 or len(operatori) != 1:
        return None, True
    m = trovati[0]
    a, op, b = m.group(1), m.group(2), m.group(3)
    if a in _COSTANTI_JS or b in _COSTANTI_JS:
        return None, False
    espr = (f'(typeof {a} === "string" && typeof {b} === "string" && Buffer.byteLength({a}) === '
            f"Buffer.byteLength({b}) && {funzione}(Buffer.from({a}), Buffer.from({b})))")
    if op.startswith("!"):
        espr = "!" + espr
    elif testo_riga[:m.start()].rstrip().endswith("(") and testo_riga[m.end():].lstrip().startswith(")"):
        espr = espr[1:-1]  # gia' tra parentesi: `if (a === b)`
    return testo_riga[:m.start()] + espr + testo_riga[m.end():], False


def javascript(root: Path, rel: str, testo: str, Correzione, note: list[str], vuole, risultati: list[dict]) -> list:
    if not vuole("confronto-non-costante"):
        return []
    from tcv.correzioni import da_testi

    righe_segnalate = _per_riga(risultati, "confronto-non-costante")
    if not righe_segnalate:
        return []
    normale = testo.replace("\r\n", "\n")
    righe = normale.split("\n")
    funzione = _timing_safe_equal(normale)
    out = []
    for riga in righe_segnalate:
        if riga > len(righe):
            continue
        if funzione is None:
            note.append(f"{rel}:{riga}: " + tr("confronto-non-costante: il file non usa il modulo crypto di Node, "
                                               "da sistemare a mano"))
            continue
        if _riga_js_decisa(righe, riga):
            continue  # chi ha scritto il codice ha gia' deciso su questa riga
        nuova, a_mano = _riga_js_con_timing_safe(righe[riga - 1], funzione)
        if a_mano:
            note.append(f"{rel}:{riga}: " + tr("confronto-non-costante: confronto non riconosciuto sulla riga, "
                                               "da sistemare a mano"))
            continue
        if nuova is None:
            continue
        righe_nuove = [*righe[:riga - 1], nuova, *righe[riga:]]
        out += da_testi(rel, normale, "\n".join(righe_nuove), "confronto-non-costante",
                        tr("confronto-non-costante: === si ferma al primo carattere diverso, e dal tempo di risposta "
                           "si indovina la firma un carattere alla volta; timingSafeEqual impiega sempre lo stesso tempo "
                           "(prima si controllano tipo e lunghezza, perche' con lunghezze diverse darebbe errore)"),
                        sicura=False)
    return out
