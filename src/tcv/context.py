"""Project context: what the scanned code actually is and uses.

Generic scanners judge single lines. The context lets the filters ask
questions such as "does this project import sqlalchemy at all?" or
"is this file a test?" before trusting a finding.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import re
import stat
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from tcv import letture, luoghi
from tcv.lingua import M_, tr

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", ".env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "target", "dist", "build", ".idea", ".vscode", "site-packages",
    "tcv-report", "release",  # release: dove electron-builder e simili mettono i programmi costruiti
}

# I file che TCV stesso scrive nel progetto mentre lavora (stato, non configurazione: AGENTS.md, «Dove sta lo stato»).
# Non sono codice del progetto: restano fuori dai file del progetto, dall'impronta della cache e dai file cambiati.
# Senza, ogni scansione (che aggiunge una riga allo storico) cambierebbe l'impronta della successiva, che non
# troverebbe mai niente in cache, e --changed li conterebbe fra le modifiche. `.tcv.toml` e' configurazione e resta:
# cambiarlo cambia i risultati. `tcv-report/` e' gia' fra le cartelle escluse.
STATO_OVUNQUE = frozenset({".tcv-history.jsonl", ".tcv-reviews.json"})  # nomi solo di TCV: in ogni cartella
STATO_IN_CIMA = frozenset({"events.jsonl", "eventi.jsonl"})  # nomi comuni: solo nella cartella analizzata


def di_stato(rel: str) -> bool:
    """Il file (posix, relativo alla cartella analizzata) e' uno di quelli che TCV scrive mentre lavora."""
    cartella, _, nome = rel.rpartition("/")
    return nome in STATO_OVUNQUE or (not cartella and nome in STATO_IN_CIMA)


LANGUAGE_BY_EXT = {
    ".py": "python", ".pyw": "python",
    ".rs": "rust",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".hpp": "cpp", ".cc": "cpp",
    ".cs": "csharp",
    ".php": "php",
    ".rb": "ruby",
    ".sh": "shell", ".bash": "shell",
    ".mq4": "mql", ".mq5": "mql", ".mqh": "mql",
    ".swift": "swift", ".kt": "kotlin", ".kts": "kotlin", ".dart": "dart", ".scala": "scala", ".lua": "lua",
}
# Linguaggi per cui THE CODE VERIFIER ha almeno un analizzatore dedicato (gli altri sono solo riconosciuti).
ANALYZED_LANGUAGES = {"python", "rust", "javascript", "typescript", "go", "java", "c", "cpp", "csharp", "php", "ruby",
                      "shell", "swift", "kotlin", "mql"}

_TEST_DIR_NAMES = {"tests", "test", "testing", "__tests__", "spec", "collaudi", "collaudo"}
# cartelle di collaudi con un nome composto che finisce con test/tests: atlas-test, integration_tests, e2e.test
_TEST_DIR_RE = re.compile(r"^.+[-_.]tests?$", re.IGNORECASE)
# codice che non arriva a chi usa il programma: esempi, dati dei collaudi, documentazione, prove di velocita'
_ESEMPI_DIR_NAMES = {"fixtures", "fixture", "examples", "example", "samples", "sample", "docs", "doc", "demo",
                     "demos", "testdata", "test-data", "test_data", "esempi", "esempio", "benchmarks", "benchmark",
                     "__fixtures__", "__mocks__", "mocks", "stories", "storybook"}
# collaudo.py, collaudo_campo.py, campo_collaudo.py: i collaudi scritti in italiano; Nome.Tests.ps1: Pester (PowerShell)
_TEST_FILE_RE = re.compile(
    r"(^test_.*\.py$|.*_test\.py$|^conftest\.py$|.*\.(test|spec)\.[jt]sx?$|.*_test\.go$"
    r"|^collaud[oi](?:[_.-].*)?\.py$|.*_collaud[oi]\.py$|.*\.[Tt]ests\.ps1$)"
)
_IMPORT_RE = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", re.M)

LOCKFILES = {
    "poetry.lock", "Pipfile.lock", "uv.lock", "pdm.lock",
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json",
    "Cargo.lock", "go.sum", "composer.lock", "Gemfile.lock",
}

# Build files that tell which ecosystems a project uses (lower-case names).
MARKERS = {
    "pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
    "composer.json": "composer", "gemfile": "bundler", "go.mod": "go",
    "cargo.toml": "cargo", "package.json": "npm", "pyproject.toml": "python",
}
MARKER_SUFFIXES = {".csproj": "dotnet", ".sln": "dotnet", ".fsproj": "dotnet"}

# Perche' uno strumento non ha letto un file (ProjectContext.segna_non_letto): ogni tipo ha la sua riga fra le lacune.
NON_LETTO_SINTASSI = "sintassi"   # non si legge come Python con l'interprete di TCV
NON_LETTO_LETTURA = "lettura"     # non si apre o non e' testo
NON_LETTO_GRANDE = "grande"       # oltre il limite di dimensione dello strumento
NON_LETTO_RIGHE = "righe"         # righe troppo lunghe saltate (il resto del file e' letto)
NON_LETTO_ALTRO = "altro"         # il motivo lo dice lo strumento

# Infrastructure as code. The kind of a YAML file is read from its first bytes.
_SNIFF_BYTES = 8192
_K8S_API = re.compile(r"^apiVersion:\s*\S+", re.M)
_K8S_KIND = re.compile(r"^kind:\s*\S+", re.M)
_ANSIBLE_PLAY = re.compile(r"^-\s+(hosts|import_playbook):\s*\S+", re.M)
_COMPOSE = re.compile(r"^(docker-)?compose(\.[\w.-]+)?\.ya?ml$")


@dataclass
class ProjectContext:
    root: Path
    files: list[str] = field(default_factory=list)          # posix, relative to root
    languages: dict[str, int] = field(default_factory=dict)  # language -> file count
    python_imports: set[str] = field(default_factory=set)    # top-level module names
    cargo_manifests: list[str] = field(default_factory=list)
    requirement_files: list[str] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)
    is_git_repo: bool = False
    excluded: list[str] = field(default_factory=list)
    markers: dict[str, list[str]] = field(default_factory=dict)  # ecosystem -> build files
    iac: dict[str, list[str]] = field(default_factory=dict)      # technology -> files
    changed: set[str] | None = None        # --changed / --staged: only these files count
    changed_base: str | None = None
    changed_languages: dict[str, int] = field(default_factory=dict)
    # Cio' che la visita non ha potuto prendere o ha saltato apposta (finisce fra le lacune e gli avvisi del report)
    lunghi: list[str] = field(default_factory=list)                     # file con percorso da 260 caratteri (Windows)
    illeggibili: list[tuple[str, str]] = field(default_factory=list)    # (file, motivo): non si aprono, esclusi
    cartelle_non_lette: list[tuple[str, str]] = field(default_factory=list)  # (cartella, motivo)
    collegamenti: list[tuple[str, str]] = field(default_factory=list)   # (cartella o file, dove porta): saltati
    # I file che uno strumento avrebbe dovuto leggere e non ha letto: strumento -> {file: (tipo, dettaglio)}
    non_letti: dict[str, dict[str, tuple[str, str]]] = field(default_factory=dict, repr=False)
    _lucchetto: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def segna_non_letto(self, strumento: str, percorso: str, tipo: str, dettaglio: str = "") -> None:
        """Uno strumento salta un file che avrebbe dovuto leggere (sintassi, dimensione, errore di lettura...): il
        report lo dice fra le lacune di copertura. `tipo` raggruppa i file con la stessa causa (vedi engine)."""
        with self._lucchetto:  # gli strumenti girano in parallelo
            self.non_letti.setdefault(strumento, {})[percorso] = (tipo, dettaglio)

    def segna_sintassi(self, strumento: str, percorso: str, riga: int | None = None) -> None:
        """Un file Python che non si legge come Python con l'interprete di TCV (di solito: sintassi piu' nuova)."""
        self.segna_non_letto(strumento, percorso, NON_LETTO_SINTASSI, M_("riga {n}", n=riga) if riga else "")

    def segna_non_testo(self, strumento: str, percorso: str) -> None:
        """Un file che non si apre o non e' testo, anche se dal nome dovrebbe esserlo."""
        self.segna_non_letto(strumento, percorso, NON_LETTO_LETTURA, M_("non si apre o non e' testo"))

    def non_letti_di(self, strumento: str) -> dict[str, tuple[str, str]]:
        with self._lucchetto:
            return dict(self.non_letti.get(strumento, {}))

    def senza_file(self, esclusi: set[str]) -> ProjectContext:
        """Lo stesso progetto senza i file `esclusi` (per gli strumenti esterni: i percorsi che non aprono). Le
        lacune segnate restano in comune con l'originale."""
        if not esclusi:
            return self
        vista = copy.copy(self)
        for nome in ("files", "cargo_manifests", "requirement_files", "lockfiles"):
            setattr(vista, nome, [f for f in getattr(self, nome) if f not in esclusi])
        vista.markers = {k: [f for f in v if f not in esclusi] for k, v in self.markers.items()}
        vista.iac = {k: [f for f in v if f not in esclusi] for k, v in self.iac.items()}
        return vista

    def has_language(self, lang: str) -> bool:
        """Is there a file in this language? With --changed: among the changed files."""
        if self.changed is not None:
            return self.changed_languages.get(lang, 0) > 0
        return self.languages.get(lang, 0) > 0

    @property
    def scan_files(self) -> list[str]:
        """The files a per-file check should read: all, or only the changed ones."""
        if self.changed is None:
            return self.files
        return [f for f in self.files if f in self.changed]

    def touches(self, paths) -> bool:
        """Without --changed always True; with it, True if one of `paths` changed."""
        return self.changed is None or any(p in self.changed for p in paths)

    def limit_to(self, changed: set[str], base: str) -> None:
        self.changed = {f for f in changed if not di_stato(f)}  # lo storico e gli altri file di TCV non sono modifiche
        self.changed_base = base
        self.changed_languages = {}
        for f in self.scan_files:
            lang = LANGUAGE_BY_EXT.get(os.path.splitext(f)[1].lower())
            if lang:
                self.changed_languages[lang] = self.changed_languages.get(lang, 0) + 1

    def has_marker(self, name: str) -> bool:
        return bool(self.markers.get(name))

    def stack(self) -> dict:
        """What the project is made of, as shown in the reports."""
        return {
            "languages": dict(sorted(self.languages.items(), key=lambda kv: -kv[1])),
            "build": {k: v[:5] for k, v in sorted(self.markers.items())},
            "infrastructure": {k: v[:5] for k, v in sorted(self.iac.items())},
        }

    def imports_module(self, name: str) -> bool:
        return name.lower() in self.python_imports

    def rel(self, path: str | os.PathLike | None) -> str | None:
        """Normalise a path reported by a tool to posix, relative to root."""
        if path is None:
            return None
        p = Path(letture.senza_prefisso(os.fspath(path)))
        if p.is_absolute():
            try:
                p = p.resolve().relative_to(self.root.resolve())
            except ValueError:
                return PurePosixPath(*p.parts).as_posix()
        s = p.as_posix()
        return s[2:] if s.startswith("./") else s

    @staticmethod
    def is_test_path(path: str | None) -> bool:
        if not path:
            return False
        parts = PurePosixPath(path).parts
        if any(part.lower() in _TEST_DIR_NAMES or _TEST_DIR_RE.match(part) for part in parts[:-1]):
            return True
        return bool(_TEST_FILE_RE.match(parts[-1])) if parts else False

    @staticmethod
    def is_example_path(path: str | None) -> bool:
        if not path:
            return False
        parts = PurePosixPath(path).parts
        return any(part.lower() in _ESEMPI_DIR_NAMES for part in parts[:-1]) or \
            bool(re.search(r"\.(?:stories|example|sample)\.\w+$", parts[-1] if parts else "", re.I))


def _excluded(rel: str, patterns: list[str]) -> bool:
    from fnmatch import fnmatch

    for pat in patterns:
        pat = pat.replace("\\", "/")
        if pat.endswith("/"):
            if rel == pat[:-1] or rel.startswith(pat):
                return True
        elif fnmatch(rel, pat):
            return True
    return False


def _istruzioni(nodi: list):
    """Tutte le istruzioni dell'albero, anche quelle dentro funzioni, classi e blocchi, senza scendere nelle
    espressioni (dove un import non puo' stare): molto piu' veloce di ast.walk, con gli stessi import."""
    pila = list(nodi)
    while pila:
        nodo = pila.pop()
        yield nodo
        for campo in ("body", "orelse", "finalbody", "handlers", "cases"):
            figli = getattr(nodo, campo, None)
            if isinstance(figli, list):
                pila.extend(figli)


def _python_imports(source: str) -> set[str]:
    names: set[str] = set()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        for m in _IMPORT_RE.finditer(source):
            mod = m.group(1) or m.group(2)
            names.add(mod.split(".")[0].lower())
        return names
    for node in _istruzioni(tree.body):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name.split(".")[0].lower())
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0].lower())
    return names


if letture.windows():
    class _RadiceWindows(type(Path())):
        """La radice del progetto su Windows: `radice / file` da' il percorso con il prefisso \\\\?\\ quando e'
        lungo, cosi' ogni lettura degli strumenti interni (`ctx.root / rel`) apre anche i file oltre i 260
        caratteri senza che ognuno debba pensarci. Per tutto il resto e' il percorso di sempre."""

        def __truediv__(self, altro):
            return _lungo(super().__truediv__(altro))

        def joinpath(self, *altri):
            return _lungo(super().joinpath(*altri))

    def _lungo(p: Path) -> Path:
        s = str(p)
        return Path(letture.percorso_lungo(s)) if len(s) >= letture.SOGLIA_PREFISSO else p

    def radice(root: Path) -> Path:
        return _RadiceWindows(root)
else:
    def radice(root: Path) -> Path:
        return root


def build_context(root: Path, exclude: list[str] | None = None,
                  max_python_bytes: int = 2_000_000) -> ProjectContext:
    root = root.resolve()
    ctx = ProjectContext(root=radice(root), excluded=list(exclude or []))
    ctx.is_git_repo = (root / ".git").exists()
    patterns = list(exclude or [])
    ricordati = _ImportRicordati(ctx.root, max_python_bytes)
    for rel, full in _visita(ctx, root, patterns):
        name = rel.rsplit("/", 1)[-1]
        ctx.files.append(rel)
        if letture.oltre_il_limite(os.path.join(str(root), rel)):
            ctx.lunghi.append(rel)
        ext = os.path.splitext(name)[1].lower()
        lang = LANGUAGE_BY_EXT.get(ext)
        if lang:
            ctx.languages[lang] = ctx.languages.get(lang, 0) + 1
        if name == "Cargo.toml":
            ctx.cargo_manifests.append(rel)
        if name in LOCKFILES:
            ctx.lockfiles.append(rel)
        if (name.startswith("requirements") and name.endswith(".txt")) or name in (
            "pyproject.toml", "Pipfile", "setup.py", "setup.cfg"
        ):
            ctx.requirement_files.append(rel)
        lower = name.lower()
        marker = MARKERS.get(lower) or MARKER_SUFFIXES.get(ext)
        if marker:
            ctx.markers.setdefault(marker, []).append(rel)
        _classify_iac(ctx, Path(full), rel, lower, ext)
        if lang == "python":
            ctx.python_imports |= ricordati.di(rel, full)
    ricordati.salva()
    return ctx


class _ImportRicordati:
    """Gli import di ogni file Python ricordati fra una scansione e l'altra nella cartella cache di TCV, finche' il
    file ha la stessa dimensione e la stessa data di modifica: leggerli con ast costa mezzo secondo su 300 file, a
    ogni scansione, anche a quella di un file solo. Mai un errore: una cache che non si legge o non si scrive conta
    come assente. Spenta con TCV_CACHE=0."""

    def __init__(self, root: Path, max_byte: int):
        self.max_byte = max_byte
        self.prima: dict = {}
        self.adesso: dict = {}
        self.file: Path | None = None
        if os.environ.get("TCV_CACHE", "").strip().lower() in ("0", "false", "no", "off"):
            return
        try:
            chiave = hashlib.sha256(os.path.normcase(str(root)).encode("utf-8", "surrogateescape")).hexdigest()[:16]
            self.file = luoghi.cache() / "import-python" / f"{chiave}.json"
            dati = json.loads(self.file.read_text(encoding="utf-8"))
            if isinstance(dati, dict) and dati.get("max_byte") == max_byte and isinstance(dati.get("file"), dict):
                self.prima = dati["file"]
        except (OSError, ValueError):
            pass

    def di(self, rel: str, full: str) -> set[str]:
        try:
            info = os.stat(full)
            firma = [info.st_size, info.st_mtime_ns]
        except OSError:
            firma = None
        voce = self.prima.get(rel)
        if firma and isinstance(voce, list) and len(voce) == 3 and voce[:2] == firma and isinstance(voce[2], list):
            self.adesso[rel] = voce
            return set(voce[2])
        text = letture.leggi_testo(full, self.max_byte)
        nomi = _python_imports(text) if text is not None else set()
        if firma and text is not None:
            self.adesso[rel] = [*firma, sorted(nomi)]
        return nomi

    def salva(self) -> None:
        if self.file is None or self.adesso == self.prima:
            return
        try:
            self.file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.file.parent, prefix=".tcv-import-", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"max_byte": self.max_byte, "file": self.adesso}, fh)
            os.replace(tmp, self.file)
        except OSError:
            pass


def _visita(ctx: ProjectContext, root: Path, patterns: list[str]):
    """I file del progetto come (rel, percorso da aprire), nello stesso ordine di os.walk dall'alto (file di una
    cartella in ordine di nome, poi le sottocartelle in ordine). Rispetto a os.walk:
    - su Windows legge con il prefisso \\\\?\\ anche le cartelle oltre i 260 caratteri;
    - non segue junction e link simbolici (portano fuori dal progetto o dentro se stesso) e li annota;
    - annota le cartelle che non si possono elencare e i file che non si aprono (aperti in esclusiva da un altro
      programma, senza permesso): quei file restano fuori, cosi' nessuno strumento fallisce del tutto per loro."""
    base = letture.percorso_lungo(str(root), sempre=True)
    radice_vera = letture.destinazione(base) or str(root)
    pila: list[tuple[str, str]] = [(base, "")]
    while pila:
        cartella, rel_dir = pila.pop()
        try:
            with os.scandir(cartella) as voci:
                voci = sorted(voci, key=lambda v: v.name)
        except OSError as exc:
            ctx.cartelle_non_lette.append((rel_dir or ".", _motivo(exc)))
            continue
        sotto: list[tuple[str, str]] = []
        for v in voci:
            rel = f"{rel_dir}/{v.name}" if rel_dir else v.name
            if _cartella(v):
                if v.name in DEFAULT_EXCLUDED_DIRS or _excluded(f"{rel}/", patterns):
                    continue
                if _salta_collegamento(ctx, v, rel, radice_vera):
                    continue
                sotto.append((v.path, rel))
                continue
            if _excluded(rel, patterns) or di_stato(rel):
                continue
            if v.is_symlink():
                if not os.path.exists(v.path):
                    continue  # collegamento rotto: non c'e' niente da leggere
                if not letture.dentro(letture.destinazione(v.path), radice_vera):
                    ctx.collegamenti.append((rel, letture.destinazione(v.path)))
                    continue
            motivo = _non_si_apre(v.path)
            if motivo:
                ctx.illeggibili.append((rel, motivo))
                continue
            yield rel, v.path
        pila.extend(reversed(sotto))


def _cartella(v: os.DirEntry) -> bool:
    try:
        return v.is_dir()
    except OSError:
        return False


def _salta_collegamento(ctx: ProjectContext, v: os.DirEntry, rel: str, radice_vera: str) -> bool:
    """Una cartella che e' una junction o un link simbolico, o che porta fuori dalla radice: non si segue."""
    try:
        info = v.stat(follow_symlinks=False)
    except OSError:
        return False
    giunzione = getattr(info, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
    rianalisi = bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    if not (v.is_symlink() or giunzione or rianalisi):
        return False
    dove = letture.destinazione(v.path)
    if v.is_symlink() or giunzione or not letture.dentro(dove, radice_vera):  # OneDrive e simili: solo se escono
        ctx.collegamenti.append((rel, dove))
        return True
    return False


def _non_si_apre(percorso: str) -> str:
    """"" se il file si apre in lettura, altrimenti il motivo (aperto in esclusiva da un altro programma, permesso
    negato...). Si prova a leggere un byte: un blocco su una parte del file si vede solo leggendo. Costa circa 0,2 ms
    per file su Windows (os.open: meno di open(), che prepara anche il buffer)."""
    try:
        fd = os.open(percorso, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        try:
            os.read(fd, 1)
        finally:
            os.close(fd)
    except OSError as exc:
        return _motivo(_errore_windows(percorso) if isinstance(exc, PermissionError) else exc)
    return ""


def _errore_windows(percorso: str) -> OSError:
    """open() in Windows perde il codice dell'errore (un file aperto in esclusiva da un altro programma diventa un
    generico "permesso negato"): lo si richiede a CreateFile, che lo conserva."""
    exc: OSError = PermissionError(13, "Permission denied")
    if os.name == "nt":
        import _winapi
        try:
            _winapi.CloseHandle(_winapi.CreateFile(percorso, 0x80000000, 7, 0, 3, 0, 0))  # lettura, condivisione piena
        except OSError as trovato:
            exc = trovato
    return exc


def _motivo(exc: OSError) -> str:
    """Il motivo per le persone, nelle due lingue quando si sa (M_), altrimenti il testo del sistema."""
    if getattr(exc, "winerror", None) in (32, 33):  # ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION
        return M_("aperto in esclusiva da un altro programma")
    if isinstance(exc, PermissionError):
        return M_("permesso negato")
    if isinstance(exc, FileNotFoundError):
        return M_("percorso non trovato (troppo lungo o sparito durante la lettura)")
    return exc.strerror or exc.__class__.__name__


def git_changed(root: Path, ref: str | None = "HEAD", staged: bool = False) -> set[str]:
    """Files changed in the working tree, relative to `root`.

    - staged: only what is in the index (what the next commit contains);
    - ref "HEAD": changes not committed yet, untracked files included;
    - another ref (a branch, a commit): everything changed since the point where
      the current branch left it (merge-base), untracked files included.
    Deleted files are not listed: there is nothing left to analyse.
    """
    from tcv.runner import first_line, run, safe_arg, which

    git = which("git")
    if not git:
        raise ValueError(tr("--changed e --staged richiedono git installato"))

    def g(*args: str) -> list[str]:
        res = run([git, "-c", "core.quotepath=off", *args], cwd=root, timeout=120)
        if res.returncode != 0:
            raise ValueError(f"git {args[0]}: {first_line(res.stderr) or res.returncode}")
        return [p for p in res.stdout.split("\0") if p]

    inside = run([git, "rev-parse", "--is-inside-work-tree"], cwd=root, timeout=60)
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        raise ValueError(tr("{cartella} non e' dentro un repository Git: --changed e --staged non si possono usare",
                            cartella=root))
    if staged:
        return set(g("diff", "--cached", "--name-only", "--relative", "--diff-filter=ACMR", "-z"))
    base = safe_arg(ref or "HEAD", "--changed")
    if base != "HEAD":
        mb = run([git, "merge-base", base, "HEAD"], cwd=root, timeout=60)
        if mb.returncode != 0 or not mb.stdout.strip():
            raise ValueError(tr("--changed: riferimento Git sconosciuto o senza storia comune con HEAD: {rif}", rif=base))
        base = mb.stdout.strip()
    files = set(g("diff", "--name-only", "--relative", "--diff-filter=ACMR", "-z", base, "--"))
    return files | set(g("ls-files", "--others", "--exclude-standard", "-z"))


def _sniff(path: Path) -> str:
    try:
        if path.stat().st_size > 1_000_000:
            return ""
        with path.open("rb") as fh:
            # UTF-16: due o quattro byte per carattere
            return letture.decodifica(fh.read(_SNIFF_BYTES * 4))[:_SNIFF_BYTES]
    except OSError:
        return ""


def _classify_iac(ctx: ProjectContext, full: Path, rel: str, lower: str, ext: str) -> None:
    def add(tech: str) -> None:
        ctx.iac.setdefault(tech, []).append(rel)

    if lower in ("dockerfile", "containerfile") or lower.startswith("dockerfile.") or ext == ".dockerfile":
        add("docker")
    elif _COMPOSE.match(lower):
        add("compose")
    elif ext in (".tf", ".tfvars"):
        add("terraform")
    elif ext == ".bicep":
        add("bicep")
    elif lower == ".gitlab-ci.yml":
        add("gitlab_ci")
    elif lower == "chart.yaml":
        add("helm")
    elif ext in (".yml", ".yaml"):
        if rel.startswith(".github/workflows/"):
            add("github_actions")
            return
        head = _sniff(full)
        if not head:
            return
        if "AWSTemplateFormatVersion" in head or ("Resources:" in head and "AWS::" in head):
            add("cloudformation")
        elif _K8S_API.search(head) and _K8S_KIND.search(head):
            add("kubernetes")
        elif _ANSIBLE_PLAY.search(head):
            add("ansible")
