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
  solo sulle righe segnalate. Non sicura.
- `certificato-non-controllato` (bandit B501): `verify=False` si elenca e basta (spesso e' voluto per un server
  locale).
- `debugger-dimenticato` (ruff T100): `breakpoint()`, `pdb.set_trace()` tolti. Sicura.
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
diventa una correzione del file intero, cosi' non si applica mai a meta'.
"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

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
        self.padri: dict[int, ast.AST] = {}
        for n in ast.walk(self.albero):
            for figlio in ast.iter_child_nodes(n):
                self.padri[id(figlio)] = n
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
        self.note.append(f"{self.rel}:{riga}: {testo}" if riga else f"{self.rel}: {testo}")

    def chiamate(self):
        for n in ast.walk(self.albero):
            if isinstance(n, ast.Call):
                yield n, py_completo(n.func, self.alias) or ""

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

    def con_riga_in_cima(self, riga_nuova: str, testo: str) -> str:
        """Il testo (gia' modificato piu' in basso) con una riga in piu' dopo gli import."""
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
            self.nota(riga, f"{regola}: la correzione romperebbe il file, da sistemare a mano")
            return False
        pezzi = da_testi(self.rel, self.testo, nuovo, regola, motivo, sicura=sicura)
        if len(pezzi) > 1:
            pezzi = [self.Correzione(self.rel, 0, self.testo, nuovo, regola, motivo, sicura=sicura)]
        for p in pezzi:
            p.righe = max(p.righe, 1)
        self.out += pezzi
        return True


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
_MOTIVO_COSTANTE = ("confronto-non-costante: == si ferma al primo carattere diverso, e dal tempo di risposta si "
                    "indovina la firma un carattere alla volta; compare_digest impiega sempre lo stesso tempo (i due "
                    "valori devono essere entrambi testi ASCII o entrambi bytes)")
_CONTESTI_SENZA_PARENTESI = (ast.If, ast.While, ast.Assert, ast.Return, ast.Assign, ast.AnnAssign, ast.Expr,
                             ast.BoolOp, ast.IfExp, ast.keyword, ast.Call, ast.Lambda)


def _confronto_costante(f: _File, risultati: list[dict]) -> None:
    for riga in _per_riga(risultati, "confronto-non-costante"):
        candidati = [n for n in ast.walk(f.albero) if isinstance(n, ast.Compare) and n.lineno == riga
                     and len(n.ops) == 1 and isinstance(n.ops[0], (ast.Eq, ast.NotEq))
                     and not any(isinstance(x, ast.Constant) and not isinstance(x.value, (str, bytes))
                                 for x in (n.left, n.comparators[0]))]
        if len(candidati) != 1:
            f.nota(riga, "confronto-non-costante: " + ("nessun confronto == da correggere sulla riga" if not candidati
                                                       else "piu' confronti sulla riga") + ", da sistemare a mano")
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
        f.proponi(nuovo, "confronto-non-costante", _MOTIVO_COSTANTE, sicura=False, riga=riga)


# ===================================================================== 3. archivi tar
_FILTRO_DAL = {(3, 8): 17, (3, 9): 17, (3, 10): 12, (3, 11): 4}


def versione_python_minima(root: Path) -> tuple[int, int, int] | None:
    """La versione di Python piu' vecchia che il progetto ammette (requires-python, python_requires,
    .python-version), o None se non si sa."""
    testi = []
    try:
        with open(root / "pyproject.toml", "rb") as fh:
            dati = tomllib.load(fh)
        testi.append(str((dati.get("project") or {}).get("requires-python") or ""))
        testi.append(str((((dati.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}).get("python") or ""))
    except (OSError, ValueError):
        pass
    try:
        cfg = (root / "setup.cfg").read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^\s*python_requires\s*=\s*(.+)$", cfg, re.M)
        testi.append(m.group(1) if m else "")
    except OSError:
        pass
    for testo in testi:
        m = re.search(r"(?:>=|~=|\^|==|>)\s*(\d+)\.(\d+)(?:\.(\d+))?", testo)
        if m:
            v = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
            if ">" in testo[:m.start() + 2] and ">=" not in testo[:m.start() + 2] and not m.group(3):
                v = (v[0], v[1] + 1, 0)  # >3.10 vuol dire 3.11 in poi (all'ingrosso)
            return v
    try:
        m = re.match(r"\s*(\d+)\.(\d+)(?:\.(\d+))?", (root / ".python-version").read_text(encoding="utf-8"))
        if m:
            return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)
    except OSError:
        pass
    return None


def filtro_disponibile(v: tuple[int, int, int] | None) -> bool | None:
    if v is None:
        return None
    if v[:2] >= (3, 12):
        return True
    patch = _FILTRO_DAL.get(v[:2])
    return patch is not None and v[2] >= patch


def _nomi_tarfile(f: _File) -> set[str]:
    """I nomi che nel file sono sempre un archivio tar aperto (with tarfile.open(...) as t, t = tarfile.open(...))."""
    legati: dict[str, list[bool]] = {}

    def apre_tar(v: ast.AST | None) -> bool:
        return isinstance(v, ast.Call) and (py_completo(v.func, f.alias) or "") in (
            "tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open", "tarfile.TarFile.taropen")

    for n in ast.walk(f.albero):
        if isinstance(n, (ast.With, ast.AsyncWith)):
            for item in n.items:
                if isinstance(item.optional_vars, ast.Name):
                    legati.setdefault(item.optional_vars.id, []).append(apre_tar(item.context_expr))
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    legati.setdefault(t.id, []).append(apre_tar(n.value))
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and isinstance(n.target, ast.Name):
            legati.setdefault(n.target.id, []).append(apre_tar(n.value))
        elif isinstance(n, (ast.For, ast.comprehension)) and isinstance(n.target, ast.Name):
            legati.setdefault(n.target.id, []).append(False)
        elif isinstance(n, ast.arg):
            legati.setdefault(n.arg, []).append(False)
    return {nome for nome, vals in legati.items() if vals and all(vals)}


def _tar(f: _File) -> None:
    nomi = _nomi_tarfile(f)
    versione = versione_python_minima(f.root)
    disponibile = filtro_disponibile(versione)
    for c, _nome in f.chiamate():
        if not (isinstance(c.func, ast.Attribute) and c.func.attr == "extractall"):
            continue
        ricevente = c.func.value
        if not ((isinstance(ricevente, ast.Name) and ricevente.id in nomi) or (
                isinstance(ricevente, ast.Call) and (py_completo(ricevente.func, f.alias) or "").startswith("tarfile."))):
            continue
        if py_kw(c, "filter") is not None or py_kw(c, "members") is not None or len(c.args) > 1 or not _senza_kwargs(c):
            continue
        cambio = _aggiungi_argomenti(f, c, 'filter="data"')
        if cambio is None:
            f.nota(c.lineno, "tar-senza-filtro: extractall su piu' righe, aggiungere filter=\"data\" a mano")
            continue
        motivo = ("bandit B202: extractall scrive dove dicono i nomi nell'archivio, anche ../../ o un percorso "
                  "assoluto, e segue i collegamenti; filter=\"data\" rifiuta questi casi")
        if disponibile is False:
            motivo += (f"; ATTENZIONE: il progetto ammette Python {'.'.join(map(str, versione or ()))}, e filter c'e' "
                       "solo da 3.12 (o 3.8.17, 3.9.17, 3.10.12, 3.11.4): con versioni piu' vecchie extractall da' errore")
        elif disponibile is None:
            motivo += ("; versione di Python del progetto non dichiarata: filter c'e' da 3.12 (o 3.8.17, 3.9.17, "
                       "3.10.12, 3.11.4)")
        f.proponi(f.sostituito([cambio]), "tar-senza-filtro", motivo, sicura=False, riga=c.lineno)


# ===================================================================== 4. sicurezza Python
_RANDOM = {"random", "randint", "randrange", "choice", "choices", "sample", "getrandbits", "shuffle", "uniform",
           "randbytes"}


def _random_segreti(f: _File) -> None:
    from tcv.tools.crittografia import analizza_py

    righe = {x.line for x in analizza_py(f.rel, f.testo, f.albero) if x.rule_id == "cripto-random-segreto"}
    if not righe:
        return
    segreti = f.modulo("secrets")
    for c, nome in f.chiamate():
        if c.lineno not in righe or not nome.startswith("random.") or nome.split(".")[-1] not in _RANDOM:
            continue
        if not (isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name)):
            f.nota(c.lineno, f"random-per-segreti: {nome.split('.')[-1]} importato da random, usare secrets a mano")
            continue
        metodo = c.func.attr
        if segreti and metodo in ("choice", "getrandbits"):
            nuovo_nome = f"{segreti}.{'choice' if metodo == 'choice' else 'randbits'}"
        else:
            nuovo_nome = f"{c.func.value.id}.SystemRandom().{metodo}"
        nuovo = f.sostituito([(f.inizio(c.func), f.fine(c.func), nuovo_nome)])
        f.proponi(nuovo, "random-per-segreti", "crittografia (cripto-random-segreto): i numeri di random si "
                  "prevedono da quelli gia' usciti, quindi il segreto si indovina; SystemRandom e secrets usano il "
                  "generatore del sistema operativo", sicura=False, riga=c.lineno)


def _mktemp(f: _File) -> None:
    for c, nome in f.chiamate():
        if nome != "tempfile.mktemp":
            continue
        if not (isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name)):
            modulo = f.modulo("tempfile")
            if modulo is None:
                f.nota(c.lineno, "mktemp: importato da tempfile, sostituire a mano con NamedTemporaryFile(delete=False)")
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
        f.proponi(nuovo, "mktemp", "bandit B306: mktemp da' solo un nome, e prima che il programma crei il file un "
                  "altro puo' crearlo al suo posto (anche come collegamento a un file importante); NamedTemporaryFile "
                  "lo crea subito, vuoto", sicura=False, riga=c.lineno)


def _jinja2(f: _File) -> None:
    for c, nome in f.chiamate():
        if nome not in ("jinja2.Environment", "jinja2.environment.Environment"):
            continue
        if py_kw(c, "autoescape") is not None:
            if isinstance(py_kw(c, "autoescape"), ast.Constant) and py_kw(c, "autoescape").value is False:  # type: ignore[union-attr]
                f.nota(c.lineno, "jinja2-autoescape: autoescape=False scritto apposta, da decidere a mano")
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
            f.nota(c.lineno, "jinja2-autoescape: Environment su piu' righe, aggiungere autoescape a mano")
            continue
        nuovo = f.sostituito([cambio])
        if not modulo and not scelta:
            nuovo = f.con_nome_importato("jinja2", "select_autoescape", nuovo)  # type: ignore[assignment]
            if nuovo is None:
                f.nota(c.lineno, "jinja2-autoescape: import di jinja2 non riconosciuto, da sistemare a mano")
                continue
        f.proponi(nuovo, "jinja2-autoescape", "bandit B701: senza autoescape un testo con <script> scritto da un "
                  "utente finisce nella pagina come codice (XSS); select_autoescape lo accende per i modelli HTML e "
                  "XML", sicura=False, riga=c.lineno)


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
            f.nota(c.lineno, "cookie-insicuro: argomenti per posizione o **, aggiungere secure/httponly a mano")
            continue
        mancano = [arg for nome, arg in (("secure", "secure=True"), ("httponly", "httponly=True"),
                                         ("samesite", 'samesite="Lax"')) if py_kw(c, nome) is None]
        scritti_falsi = [nome for nome in ("secure", "httponly") if isinstance(py_kw(c, nome), ast.Constant)
                         and py_kw(c, nome).value is False]  # type: ignore[union-attr]
        if scritti_falsi:
            f.nota(c.lineno, f"cookie-insicuro: {', '.join(scritti_falsi)}=False scritto apposta, da decidere a mano")
        if not mancano:
            continue
        cambio = _aggiungi_argomenti(f, c, ", ".join(mancano))
        if cambio is None:
            f.nota(c.lineno, "cookie-insicuro: set_cookie su piu' righe, aggiungere a mano: " + ", ".join(mancano))
            continue
        f.proponi(f.sostituito([cambio]), "cookie-insicuro", "web (web-cookie): senza HttpOnly uno script della "
                  "pagina legge il cookie di sessione, senza Secure viaggia anche su http; su un server di prova solo "
                  "http il cookie con Secure non parte", sicura=False, riga=c.lineno)


def _jwt(f: _File) -> None:
    from tcv.tools.web import _JWT_PY, _py_jwt_senza_firma

    for c, nome in f.chiamate():
        if nome not in _JWT_PY or not nome.endswith("decode") or not _py_jwt_senza_firma(c):
            continue
        chiave = len(c.args) > 1 or py_kw(c, "key") is not None
        if not chiave or py_kw(c, "algorithms") is None:
            f.nota(c.lineno, "jwt-senza-firma: per verificare la firma servono la chiave e algorithms=[...], "
                             "da sistemare a mano")
            continue
        if c.lineno != c.end_lineno or not _senza_kwargs(c):
            f.nota(c.lineno, "jwt-senza-firma: jwt.decode su piu' righe, togliere verify_signature: False a mano")
            continue
        argomenti = [f.src(a) for a in c.args]
        for k in c.keywords:
            if k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False:
                continue
            if k.arg == "options" and isinstance(k.value, ast.Dict):
                voci = [(kk, vv) for kk, vv in zip(k.value.keys, k.value.values, strict=True)
                        if not (isinstance(kk, ast.Constant) and kk.value in ("verify_signature", "verify")
                                and isinstance(vv, ast.Constant) and vv.value is False)]
                if any(kk is None for kk, _ in voci):
                    argomenti = []
                    break
                if voci:
                    argomenti.append("options={" + ", ".join(f"{f.src(kk)}: {f.src(vv)}" for kk, vv in voci) + "}")  # type: ignore[arg-type]
                continue
            argomenti.append(f"{k.arg}={f.src(k.value)}")
        if not argomenti:
            continue
        nuovo = f.sostituito([(f.inizio(c), f.fine(c), f"{f.src(c.func)}({', '.join(argomenti)})")])
        f.proponi(nuovo, "jwt-senza-firma", "web (web-jwt-non-verificato): senza verificare la firma chiunque "
                  "scrive un token con i dati che vuole (un altro utente, admin) e viene accettato; i token falsi ora "
                  "vengono rifiutati", sicura=False, riga=c.lineno)


def _send_file(f: _File, risultati: list[dict]) -> None:
    righe = {int(r["line"]) for r in risultati if r.get("rule_id") == "external-to-path" and r.get("line")}
    for c, nome in f.chiamate():
        if c.lineno not in righe or nome != "flask.send_file" or not c.args or not _senza_kwargs(c):
            continue
        arg = c.args[0]
        cartella = dato = None
        if isinstance(arg, ast.JoinedStr) and len(arg.values) == 2 and isinstance(arg.values[0], ast.Constant) \
                and isinstance(arg.values[1], ast.FormattedValue) and arg.values[1].conversion == -1 \
                and arg.values[1].format_spec is None and str(arg.values[0].value).endswith("/"):
            cartella, dato = str(arg.values[0].value).rstrip("/"), arg.values[1].value
        elif isinstance(arg, ast.Call) and py_completo(arg.func, f.alias) == "os.path.join" and len(arg.args) == 2 \
                and isinstance(arg.args[0], ast.Constant) and isinstance(arg.args[0].value, str):
            cartella, dato = arg.args[0].value, arg.args[1]
        if not cartella or dato is None:
            f.nota(c.lineno, "send-file-percorso: percorso non nella forma \"cartella/{nome}\", usare "
                             "send_from_directory a mano")
            continue
        flask = f.modulo("flask")
        funzione = f"{flask}.send_from_directory" if flask else (f.importato("flask.send_from_directory")
                                                                 or "send_from_directory")
        resto = [f.src(a) for a in c.args[1:]] + [f"{k.arg}={f.src(k.value)}" for k in c.keywords]
        testo_chiamata = f"{funzione}({', '.join([repr(cartella), f.src(dato), *resto])})"
        nuovo = f.sostituito([(f.inizio(c), f.fine(c), testo_chiamata)])
        if not flask and not f.importato("flask.send_from_directory"):
            nuovo = f.con_nome_importato("flask", "send_from_directory", nuovo)  # type: ignore[assignment]
            if nuovo is None:
                f.nota(c.lineno, "send-file-percorso: import di flask non riconosciuto, da sistemare a mano")
                continue
        f.proponi(nuovo, "send-file-percorso", "flow (external-to-path): con un nome come ../../.env si scarica "
                  "qualunque file del server; send_from_directory rifiuta i nomi che escono dalla cartella "
                  "(risponde 404)", sicura=False, riga=c.lineno)


def _certificato(f: _File) -> None:
    for c, nome in f.chiamate():
        v = py_kw(c, "verify")
        if nome.split(".")[0] in ("requests", "httpx") and isinstance(v, ast.Constant) and v.value is False:
            f.nota(c.lineno, "certificato-non-controllato (bandit B501): verify=False, il certificato del server non "
                             "si controlla; se e' un server locale voluto lascialo, altrimenti toglilo")


# ===================================================================== 5. difetti che ruff vede ma non corregge
_DEBUGGER = {"breakpoint", "builtins.breakpoint", "pdb.set_trace", "ipdb.set_trace", "ipdb.sset_trace",
             "pudb.set_trace", "celery.contrib.rdb.set_trace", "debugpy.breakpoint"}
_MODULI_DEBUGGER = {"pdb", "ipdb", "pudb"}


def _debugger(f: _File) -> None:
    per_riga: dict[int, list[ast.stmt]] = {}
    for n in ast.walk(f.albero):
        if isinstance(n, ast.stmt):
            for r in range(n.lineno, (n.end_lineno or n.lineno) + 1):
                per_riga.setdefault(r, []).append(n)
    usi: dict[str, int] = {}
    for n in ast.walk(f.albero):
        if isinstance(n, ast.Name):
            usi[n.id] = usi.get(n.id, 0) + 1
    for n in ast.walk(f.albero):
        if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)):
            continue
        nome = py_completo(n.value.func, f.alias) or ""
        if nome not in _DEBUGGER:
            continue
        r1, r2 = n.lineno, n.end_lineno or n.lineno
        sulla_riga = {id(s): s for r in range(r1, r2 + 1) for s in per_riga.get(r, [])
                      if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.If, ast.For,
                                            ast.While, ast.With, ast.Try, ast.AsyncFor, ast.AsyncWith))}
        altri = [s for s in sulla_riga.values() if s is not n]
        # `import pdb; pdb.set_trace()`: si toglie la riga intera se il modulo non serve altrove
        da_togliere = all(isinstance(s, ast.Import) and all(a.name in _MODULI_DEBUGGER and
                                                            usi.get(a.asname or a.name, 0) <= 1 for a in s.names)
                          for s in altri)
        if not da_togliere:
            f.nota(r1, "debugger-dimenticato: la chiamata divide la riga con altro codice, toglierla a mano")
            continue
        padre = f.padre(n)
        blocco = next((getattr(padre, campo) for campo in ("body", "orelse", "finalbody")
                       if isinstance(getattr(padre, campo, None), list) and n in getattr(padre, campo)), None)
        a, b = f.inizi[r1 - 1], f.inizi[r2]
        ind = re.match(r"\s*", f.righe[r1 - 1]).group(0)  # type: ignore[union-attr]
        restano = [s for s in (blocco or []) if s is not n and not any(s is x for x in altri)]
        sostituto = f"{ind}pass\n" if blocco is not None and not restano else ""
        f.proponi(f.sostituito([(a, b, sostituto)]), "debugger-dimenticato",
                  f"ruff T100: {nome.split('.')[-1]}() ferma il programma ad aspettare chi lo guida da tastiera (un "
                  "servizio o un programma senza console resta bloccato)", sicura=True, riga=r1)


def _e_dataclass(f: _File, classe: ast.ClassDef) -> bool:
    for d in classe.decorator_list:
        nome = py_completo(d.func if isinstance(d, ast.Call) else d, f.alias) or ""
        if nome == "dataclasses.dataclass":
            return True
    return False


def _dataclass(f: _File) -> None:
    for classe in ast.walk(f.albero):
        if not isinstance(classe, ast.ClassDef) or not _e_dataclass(f, classe):
            continue
        cambi = []
        for st in classe.body:
            if not isinstance(st, ast.AnnAssign) or st.value is None or "ClassVar" in f.src(st.annotation):
                continue
            v = st.value
            vuoto = {ast.List: "list", ast.Dict: "dict", ast.Set: "set"}
            fabbrica = None
            if type(v) in vuoto:
                pieno = bool(getattr(v, "elts", None) or getattr(v, "keys", None))
                fabbrica = f"lambda: {f.src(v)}" if pieno else vuoto[type(v)]  # type: ignore[index]
            elif isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in ("list", "dict", "set") \
                    and not v.args and not v.keywords:
                fabbrica = v.func.id
            if fabbrica:
                cambi.append((v, fabbrica))
        if not cambi:
            continue
        campo = f.importato("dataclasses.field")
        modulo = f.modulo("dataclasses")
        nome_field = campo or (f"{modulo}.field" if modulo else "field")
        nuovo = f.sostituito([(f.inizio(v), f.fine(v), f"{nome_field}(default_factory={fab})") for v, fab in cambi])
        if not campo and not modulo:
            nuovo = f.con_nome_importato("dataclasses", "field", nuovo)  # type: ignore[assignment]
            if nuovo is None:
                f.nota(classe.lineno, "dataclass-mutabile: import di dataclasses non riconosciuto, da sistemare a mano")
                continue
        f.proponi(nuovo, "dataclass-mutabile", "ruff RUF008: un elenco o un dizionario come valore predefinito di "
                  "una dataclass sarebbe uno solo per tutti gli oggetti (Python lo rifiuta del tutto); "
                  "default_factory ne crea uno nuovo per ogni oggetto", sicura=True, riga=classe.lineno)


def _lock(f: _File) -> None:
    cambi = []
    righe_nuove = []
    usati = {n.id for n in ast.walk(f.albero) if isinstance(n, ast.Name)}
    for n in ast.walk(f.albero):
        if not isinstance(n, (ast.With, ast.AsyncWith)):
            continue
        for item in n.items:
            c = item.context_expr
            nome = py_completo(c.func, f.alias) if isinstance(c, ast.Call) else None
            if nome not in ("threading.Lock", "threading.RLock") or c.args or c.keywords:  # type: ignore[union-attr]
                continue
            locale = f.src(c.func)  # type: ignore[union-attr]
            if "." not in locale and not any(isinstance(s, ast.ImportFrom) and any((a.asname or a.name) == locale
                                                                                  for a in s.names)
                                             for s in f.albero.body):
                f.nota(n.lineno, "lock-inutile: Lock importato dentro una funzione, da sistemare a mano")
                continue
            funzione = next((p.name for p in _antenati(f, n) if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef))),
                            "modulo")
            base = re.sub(r"\W", "_", f"_lock_{funzione}")
            nome_lock, k = base, 2
            while nome_lock in usati:
                nome_lock, k = f"{base}_{k}", k + 1
            usati.add(nome_lock)
            cambi.append((f.inizio(c), f.fine(c), nome_lock))
            righe_nuove.append(f"{nome_lock} = {locale}()  # uno solo per tutte le chiamate: cosi' protegge davvero")
    if not cambi:
        return
    nuovo = f.sostituito(cambi)
    for riga in reversed(righe_nuove):
        nuovo = f.con_riga_in_cima(riga, nuovo)
    f.proponi(nuovo, "lock-inutile", "ruff PLW2101: un lock creato dentro il with e' nuovo a ogni chiamata, quindi "
              "nessuno lo aspetta e non protegge niente; creato una volta sola a livello di modulo le chiamate si "
              "mettono in fila", sicura=False)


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
    for n in ast.walk(f.albero):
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
        f.proponi(nuovo, "confronto-nan", "ruff PLW0177: NaN non e' uguale a niente, nemmeno a se stesso, quindi "
                  "il confronto con == e' sempre falso; isnan riconosce davvero i NaN", sicura=False, riga=n.lineno)


# ===================================================================== 6. SQL parametrizzato
_SQL = re.compile(r"^\s*(?:select|insert|update|delete|with|replace)\b", re.I)
_DRIVER_PUNTO = {"sqlite3": "?", "psycopg2": "%s", "psycopg": "%s", "pymysql": "%s", "MySQLdb": "%s",
                 "mysql": "%s", "mysql.connector": "%s"}


def _pezzi_sql(f: _File, arg: ast.AST) -> list[str | ast.expr] | None:
    """La query come pezzi: testi fissi ed espressioni, o None se non si ricostruisce con certezza."""
    if isinstance(arg, ast.JoinedStr):
        out: list[str | ast.expr] = []
        for v in arg.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                out.append(v.value)
            elif isinstance(v, ast.FormattedValue) and v.conversion == -1 and v.format_spec is None:
                out.append(v.value)
            else:
                return None
        return out
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
        sinistra, destra = _pezzi_sql(f, arg.left), _pezzi_sql(f, arg.right)
        return sinistra + destra if sinistra is not None and destra is not None else None
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return [arg.value]
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod) and isinstance(arg.left, ast.Constant) \
            and isinstance(arg.left.value, str):
        valori = arg.right.elts if isinstance(arg.right, ast.Tuple) else [arg.right]
        testi = re.split(r"%s", arg.left.value)
        if len(testi) - 1 != len(valori) or "%" in "".join(testi).replace("%%", ""):
            return None
        out = []
        for i, t in enumerate(testi):
            out.append(t.replace("%%", "%"))
            if i < len(valori):
                out.append(valori[i])
        return out
    if isinstance(arg, ast.expr):
        return [arg]
    return None


def _query_con_segnaposti(pezzi: list[str | ast.expr], segno) -> tuple[str, list[ast.expr]] | None:
    """La query con un segnaposto al posto di ogni valore '...' e i valori, o None se un valore non sta da solo
    tra apici (allora potrebbe essere il nome di una tabella o un pezzo di query)."""
    testo, valori = "", []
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


def _sql(f: _File) -> None:
    driver = {segno for mod, segno in _DRIVER_PUNTO.items() if mod in f.alias.values()
              or any(v.startswith(mod + ".") for v in f.alias.values())}
    for c, nome in f.chiamate():
        if not (isinstance(c.func, ast.Attribute) and c.func.attr == "execute") or len(c.args) != 1 or c.keywords:
            continue
        arg = c.args[0]
        testo_sql = isinstance(arg, ast.Call) and (py_completo(arg.func, f.alias) or "") in (
            "sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text")
        sorgente = arg.args[0] if testo_sql and len(arg.args) == 1 else arg  # type: ignore[union-attr]
        if isinstance(sorgente, ast.Constant) or (testo_sql and len(arg.args) != 1):  # type: ignore[union-attr]
            continue
        pezzi = _pezzi_sql(f, sorgente)
        if not pezzi or not any(not isinstance(p, str) for p in pezzi):
            continue
        primo = next((p for p in pezzi if isinstance(p, str)), "")
        if not isinstance(pezzi[0], str) or not _SQL.match(primo):
            continue
        if testo_sql:
            usati: set[str] = set()

            def segno(espr, i, usati=usati):
                base = espr.id if isinstance(espr, ast.Name) else f"p{i + 1}"
                nome_p, k = base, 2
                while nome_p in usati:
                    nome_p, k = f"{base}{k}", k + 1
                usati.add(nome_p)
                return f":{nome_p}"
        elif len(driver) == 1:
            unico = next(iter(driver))

            def segno(espr, i, unico=unico):
                return unico
        else:
            f.nota(c.lineno, "sql-concatenato: " + ("driver del database non riconosciuto" if not driver else
                             "piu' driver nel file") + ", usare i parametri a mano")
            continue
        risultato = _query_con_segnaposti(list(pezzi), segno)
        if risultato is None:
            f.nota(c.lineno, "sql-concatenato (bandit B608): un pezzo della query non e' un valore tra apici (nome "
                             "di tabella o di colonna?), lasciato com'e'")
            continue
        query, valori = risultato
        if not testo_sql and segno(None, 0) == "%s" and "%" in query.replace("%s", ""):
            f.nota(c.lineno, "sql-concatenato: la query contiene %, usare i parametri a mano")
            continue
        letterale = '"' + query.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'
        if testo_sql:
            nomi = re.findall(r":(\w+)", query)
            parametri = "{" + ", ".join(f'"{n}": {f.src(v)}' for n, v in zip(nomi, valori, strict=True)) + "}"
            nuova_arg = f"{f.src(arg.func)}({letterale})"  # type: ignore[union-attr]
        else:
            parametri = "(" + ", ".join(f.src(v) for v in valori) + ("," if len(valori) == 1 else "") + ")"
            nuova_arg = letterale
        nuovo = f.sostituito([(f.inizio(arg), f.fine(arg), f"{nuova_arg}, {parametri}")])
        f.proponi(nuovo, "sql-concatenato", "bandit B608: un valore incollato nella query con un apice dentro (O'Brien, "
                  "o ' OR '1'='1) cambia la query; con i segnaposti il database lo riceve a parte, sempre come valore "
                  "(un valore None diventa NULL, non il testo 'None')", sicura=False, riga=c.lineno)


# ===================================================================== 7. NaN e infinito dai dati esterni
def _pydantic_1(root: Path) -> bool:
    """Il progetto fissa Pydantic 1 (nei requisiti o nel lockfile)."""
    for nome in ("pyproject.toml", "requirements.txt", "requirements.in", "setup.cfg", "setup.py", "poetry.lock",
                 "uv.lock", "Pipfile", "Pipfile.lock"):
        try:
            testo = (root / nome).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(r"pydantic['\"]?\s*(?:\[[^\]]*\])?\s*(?:==|~=|<=?|\^)\s*['\"]?1\.", testo, re.I) or \
                re.search(r'name\s*=\s*"pydantic"\s*\n\s*version\s*=\s*"1\.', testo):
            return True
    return False


def _numero_nan(f: _File, risultati: list[dict]) -> None:
    for riga in _per_riga(risultati, "numero-nan"):
        stmt = next((n for n in ast.walk(f.albero) if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.lineno == riga),
                    None)
        classe = next((p for p in _antenati(f, stmt) if isinstance(p, ast.ClassDef)), None) if stmt else None
        if isinstance(stmt, ast.AnnAssign) and classe is not None and isinstance(stmt.target, ast.Name) \
                and any((py_completo(b, f.alias) or "").endswith("BaseModel") for b in classe.bases):
            _campo_pydantic(f, stmt, riga)
            continue
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name) \
                and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name) \
                and stmt.value.func.id == "float" and len(stmt.value.args) == 1 and isinstance(f.padre(stmt), ast.AST) \
                and f.righe[(stmt.end_lineno or riga) - 1].rstrip().endswith(")") \
                and not f.righe[(stmt.end_lineno or riga) - 1].rstrip().endswith(";"):
            nome = stmt.targets[0].id
            ind = re.match(r"\s*", f.righe[riga - 1]).group(0)  # type: ignore[union-attr]
            passo = "\t" if ind.startswith("\t") else "    "
            math = f.modulo("math")
            controllo = (f"{ind}if not {math or 'math'}.isfinite({nome}):\n"
                         f"{ind}{passo}raise ValueError(f\"numero non valido: {{{nome}!r}}\")\n")
            a = f.inizi[stmt.end_lineno or riga]
            nuovo = f.testo[:a] + controllo + f.testo[a:]
            if math is None:
                nuovo = f.con_riga_in_cima("import math", nuovo)
            f.proponi(nuovo, "numero-nan", "numero-nan: float() accetta anche \"nan\" e \"inf\", che passano tutti i "
                      "controlli (nan > 0 e nan < 0 sono entrambi falsi) e rovinano i calcoli; ora si rifiutano",
                      sicura=False, riga=riga)
            continue
        f.nota(riga, "numero-nan: float() dentro un'espressione, aggiungere a mano il controllo con math.isfinite")


def _campo_pydantic(f: _File, stmt: ast.AnnAssign, riga: int) -> None:
    tipo = f.src(stmt.annotation).replace(" ", "")
    if tipo not in ("float", "Optional[float]", "float|None", "None|float", "typing.Optional[float]"):
        f.nota(riga, f"numero-nan: campo di tipo {tipo}, aggiungere allow_inf_nan=False a mano")
        return
    if _pydantic_1(f.root):
        if tipo != "float" or stmt.value is not None and isinstance(stmt.value, ast.Call):
            f.nota(riga, "numero-nan: con Pydantic 1 usare confloat(allow_inf_nan=False) a mano")
            return
        nome = f.importato("pydantic.confloat") or (f"{f.modulo('pydantic')}.confloat" if f.modulo("pydantic")
                                                    else "confloat")
        nuovo = f.sostituito([(f.inizio(stmt.annotation), f.fine(stmt.annotation), f"{nome}(allow_inf_nan=False)")])
        mancante = "confloat"
    else:
        nome = f.importato("pydantic.Field") or (f"{f.modulo('pydantic')}.Field" if f.modulo("pydantic") else "Field")
        v = stmt.value
        if isinstance(v, ast.Call) and (py_completo(v.func, f.alias) or "") == "pydantic.Field":
            if py_kw(v, "allow_inf_nan") is not None:
                return
            cambio = _aggiungi_argomenti(f, v, "allow_inf_nan=False")
            if cambio is None:
                f.nota(riga, "numero-nan: Field su piu' righe, aggiungere allow_inf_nan=False a mano")
                return
            nuovo = f.sostituito([cambio])
            nome = f.src(v.func)
        elif v is None:
            fine = f.fine(stmt.annotation)
            nuovo = f.testo[:fine] + f" = {nome}(allow_inf_nan=False)" + f.testo[fine:]
        else:
            nuovo = f.sostituito([(f.inizio(v), f.fine(v), f"{nome}({f.src(v)}, allow_inf_nan=False)")])
        mancante = "Field"
    if nome == mancante:  # da importare
        nuovo = f.con_nome_importato("pydantic", mancante, nuovo)  # type: ignore[assignment]
        if nuovo is None:
            f.nota(riga, "numero-nan: import di pydantic non riconosciuto, da sistemare a mano")
            return
    f.proponi(nuovo, "numero-nan", "numero-nan: un campo float accetta anche nan e inf dal JSON, che passano tutti i "
              "controlli e rovinano i calcoli; allow_inf_nan=False li rifiuta con un errore di validazione",
              sicura=False, riga=riga)


# ===================================================================== punto d'ingresso
def python(root: Path, rel: str, testo: str, Correzione, note: list[str], vuole, risultati: list[dict]) -> list:
    """Le correzioni del file Python `rel` (testo di oggi `testo`). `risultati` sono i risultati attivi
    dell'ultima scansione su questo file (dict del report: tool, rule_id, line, ...), vuoti senza scansione."""
    try:
        f = _File(root, rel, testo, Correzione, note)
    except (SyntaxError, ValueError, RecursionError):
        return []
    passi = (
        ("confronto-non-costante", lambda: _confronto_costante(f, risultati)),
        ("tar-senza-filtro", lambda: _tar(f)),
        ("random-per-segreti", lambda: _random_segreti(f)),
        ("mktemp", lambda: _mktemp(f)),
        ("jinja2-autoescape", lambda: _jinja2(f)),
        ("cookie-insicuro", lambda: _cookie(f)),
        ("jwt-senza-firma", lambda: _jwt(f)),
        ("send-file-percorso", lambda: _send_file(f, risultati)),
        ("certificato-non-controllato", lambda: _certificato(f)),
        ("debugger-dimenticato", lambda: _debugger(f)),
        ("dataclass-mutabile", lambda: _dataclass(f)),
        ("lock-inutile", lambda: _lock(f)),
        ("confronto-nan", lambda: _confronto_nan(f)),
        ("sql-concatenato", lambda: _sql(f)),
        ("numero-nan", lambda: _numero_nan(f, risultati)),
    )
    for regola, passo in passi:
        if vuole(regola):
            passo()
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


def javascript(root: Path, rel: str, testo: str, Correzione, note: list[str], vuole, risultati: list[dict]) -> list:
    if not vuole("confronto-non-costante"):
        return []
    from tcv.correzioni import da_testi

    righe_segnalate = _per_riga(risultati, "confronto-non-costante")
    if not righe_segnalate:
        return []
    normale = testo.replace("\r\n", "\n")
    righe = normale.split("\n")
    funzione = "timingSafeEqual" if _CRYPTO_SAFE.search(normale) else next(
        (f"{m.group(1)}.timingSafeEqual" for p in _CRYPTO_NOME if (m := p.search(normale))), None)
    out = []
    for riga in righe_segnalate:
        if riga > len(righe):
            continue
        if funzione is None:
            note.append(f"{rel}:{riga}: confronto-non-costante: il file non usa il modulo crypto di Node, "
                        "da sistemare a mano")
            continue
        testo_riga = righe[riga - 1]
        trovati = list(_UGUALE_JS.finditer(testo_riga))
        operatori = re.findall(r"[=!]==?(?![=>])", re.sub(r"[<>]=|=>", "", testo_riga))
        if len(trovati) != 1 or len(operatori) != 1:
            note.append(f"{rel}:{riga}: confronto-non-costante: confronto non riconosciuto sulla riga, "
                        "da sistemare a mano")
            continue
        m = trovati[0]
        a, op, b = m.group(1), m.group(2), m.group(3)
        if a in ("null", "undefined", "true", "false") or b in ("null", "undefined", "true", "false"):
            continue
        espr = (f'(typeof {a} === "string" && typeof {b} === "string" && Buffer.byteLength({a}) === '
                f"Buffer.byteLength({b}) && {funzione}(Buffer.from({a}), Buffer.from({b})))")
        if op.startswith("!"):
            espr = "!" + espr
        nuova = testo_riga[:m.start()] + espr + testo_riga[m.end():]
        righe_nuove = [*righe[:riga - 1], nuova, *righe[riga:]]
        out += da_testi(rel, normale, "\n".join(righe_nuove), "confronto-non-costante",
                        "confronto-non-costante: === si ferma al primo carattere diverso, e dal tempo di risposta si "
                        "indovina la firma un carattere alla volta; timingSafeEqual impiega sempre lo stesso tempo "
                        "(prima si controllano tipo e lunghezza, perche' con lunghezze diverse darebbe errore)",
                        sicura=False)
    return out
