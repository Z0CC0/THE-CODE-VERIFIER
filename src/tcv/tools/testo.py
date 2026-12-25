"""Strumento interno `testo`: caratteri che non si vedono e conflitti di git dimenticati, in ogni file di testo.

- controlli della direzione del testo (bidi: U+202A-202E, U+2066-2069): il codice appare in un ordine e il
  compilatore lo legge in un altro (Trojan Source). Le righe che contengono lettere arabe, ebraiche o di altre
  scritture da destra a sinistra non contano: li' servono davvero. In Python li segnalano gia' ruff e bandit;
- caratteri invisibili (spazio a larghezza zero, joiner, word joiner, riempitivi coreani
  usati come nomi di variabile): il testo sembra uguale a un altro ma non lo e'. Le emoji composte (con lo zero
  width joiner) e le scritture che lo usano (persiano, indiane) non contano, ne' un carattere invisibile da solo
  tra virgolette (un testo «vuoto» voluto);
- caratteri «tag» (U+E0000-E007F): un testo ASCII intero che non si vede, il modo per nascondere istruzioni a un
  assistente AI. Restano fuori le bandiere delle regioni (la bandiera nera seguita dai tag);
- lunghe file di selettori di variante (U+FE00-FE0F, U+E0100-E01EF): un selettore serve dopo un'emoji o un
  ideogramma, quattro o piu' di seguito sono dati nascosti (cosi' si nasconde codice nelle estensioni);
- marcatori di conflitto di git rimasti (`<<<<<<<`, `=======`, `>>>>>>>`): il file non si compila o non si legge.

Nei file di istruzioni per un assistente AI (SKILL.md, AGENTS.md, CLAUDE.md...) la gravita' sale: li' un testo
invisibile e' un ordine che chi installa non vede.
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.agenti import file_istruzioni, radici_plugin
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr

MAX_BYTES = 2_000_000
_CODICE = {".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx", ".vue", ".svelte", ".rs", ".go", ".java",
           ".kt", ".kts", ".swift", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs", ".php", ".rb", ".lua", ".dart", ".scala",
           ".ps1", ".psm1", ".psd1", ".sh", ".bash", ".zsh", ".bat", ".cmd", ".mq4", ".mq5", ".mqh", ".sql", ".py",
           ".pyw", ".slint", ".gradle"}
_DATI = {".md", ".mdx", ".mdc", ".markdown", ".rst", ".txt", ".json", ".jsonc", ".json5", ".toml", ".yml", ".yaml",
         ".ini", ".cfg", ".conf", ".xml", ".html", ".htm", ".css", ".scss", ".less", ".svg", ".env", ".properties",
         ".csv", ".tsv", ".tf", ".hcl", ".lock", ".gitattributes", ".gitignore", ".editorconfig"}
_NOMI = {"dockerfile", "makefile", ".cursorrules", ".windsurfrules", ".clinerules", "license", "readme", "codeowners",
         "jenkinsfile", "vagrantfile", "gemfile", "procfile", ".npmrc", ".env"}
_PYTHON = (".py", ".pyw")
_SALTA = (".min.js", ".min.css", ".map")

_BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
_ZW = "\u200b\u200c\u200d\u2060\u2061\u2062\u2063\u2064\u180e\u115f\u1160\u3164\uffa0"
_SOSPETTI = re.compile(f"[{_BIDI}{_ZW}\U000e0000-\U000e007f\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_RTL = re.compile("[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc\U00010800-\U00010fff\U0001e800-\U0001efff]")
_HANGUL = re.compile("[\uac00-\ud7a3\u1100-\u11ff\u3131-\u318e]")
_SELETTORI = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")
_TAG = re.compile("[\U000e0000-\U000e007f]+")
_BANDIERA = "\U0001f3f4"
_CONFLITTO = re.compile(r"^<{7}(?:[ \t].*)?\r?\n(?:.*\n)*?={7}\r?\n(?:.*\n)*?>{7}(?:[ \t].*)?\r?$", re.MULTILINE)
_RECINTO = re.compile(r"^(?:```|~~~)", re.MULTILINE)


def _f(regola: str, msg: str, rel: str, riga: int, sev: Severity, cat: Category = Category.SECURITY,
       cwe: str = "CWE-1007") -> Finding:
    return Finding(tool="testo", rule_id=f"testo-{regola}", message=msg, severity=sev, category=cat, path=rel, line=riga,
                   cwe=[cwe])


def di_testo(rel: str) -> bool:
    p = PurePosixPath(rel)
    nome = p.name.lower()
    if nome.endswith(_SALTA):
        return False
    return p.suffix.lower() in _CODICE | _DATI or nome in _NOMI or nome.startswith(".env")


def leggi(path: Path) -> str:
    """Il testo (anche UTF-16 con BOM, come gli script di PowerShell salvati da Windows), "" se binario o enorme."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return ""
        raw = path.read_bytes()
    except OSError:
        return ""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return ""
    if b"\0" in raw[:4096]:
        return ""
    return raw.decode("utf-8", errors="replace").removeprefix("\ufeff")


def _emoji(c: str) -> bool:
    o = ord(c)
    return o >= 0x1F000 or 0x2190 <= o <= 0x2BFF or o in (0xFE0F, 0x20E3, 0x00A9, 0x00AE, 0x3030, 0x303D) \
        or 0x1F3FB <= o <= 0x1F3FF


def _lettera_non_latina(c: str) -> bool:
    return ord(c) > 0x2FF and unicodedata.category(c)[0] in "LM"


def _zw_legittimo(testo: str, i: int, c: str) -> bool:
    prima = testo[i - 1] if i > 0 else ""
    dopo = testo[i + 1] if i + 1 < len(testo) else ""
    if c in "\u200d\u200c" and ((prima and (_emoji(prima) or _lettera_non_latina(prima)))
                                or (dopo and (_emoji(dopo) or _lettera_non_latina(dopo)))):
        return True  # emoji composte, persiano, scritture indiane
    if c in "\u3164\uffa0\u115f\u1160":
        riga = testo[testo.rfind("\n", 0, i) + 1:testo.find("\n", i) if "\n" in testo[i:] else len(testo)]
        return bool(_HANGUL.search(riga.replace(c, "")))
    # da solo tra virgolette: un testo che sembra vuoto ma non lo e', scritto apposta ("\u200b" per Discord)
    return prima in "\"'`" and dopo in "\"'`" and prima != ""


def analizza(rel: str, testo: str, istruzioni: bool = False) -> list[Finding]:
    out: list[Finding] = []
    suffisso = PurePosixPath(rel).suffix.lower()
    codice = suffisso in _CODICE
    python = rel.lower().endswith(_PYTHON)
    if _SOSPETTI.search(testo):
        out += _invisibili(rel, testo, istruzioni, codice, python)
    if "<<<<<<<" in testo and ">>>>>>>" in testo:
        out += _conflitti(rel, testo, suffisso)
    return out


def _riga_di(testo: str, pos: int) -> int:
    return testo.count("\n", 0, pos) + 1


def _tag_e_selettori(testo: str, trovati: dict[str, list[int]]) -> set[int]:
    """Segna i caratteri «tag» e le file di selettori di variante; restituisce le posizioni che coprono."""
    coperti: set[int] = set()
    for m in _TAG.finditer(testo):
        coperti.update(range(m.start(), m.end()))
        prima = testo[max(0, m.start() - 1):m.start()]
        if prima == _BANDIERA and m.group().endswith("\U000e007f"):
            continue  # bandiera di una regione (Inghilterra, Scozia, Galles)
        trovati.setdefault("tag", []).append(_riga_di(testo, m.start()))
    for m in _SELETTORI.finditer(testo):
        coperti.update(range(m.start(), m.end()))
        trovati.setdefault("selettori", []).append(_riga_di(testo, m.start()))
    return coperti


def _tipo_sospetto(testo: str, i: int, c: str, python: bool) -> str | None:
    """'bidi' o 'invisibili' per un carattere sospetto fuori dai tag e dalle file di selettori; None se legittimo."""
    if c in _BIDI:
        riga = testo[testo.rfind("\n", 0, i) + 1:(testo.find("\n", i) + 1 or len(testo) + 1) - 1]
        return "bidi" if not python and not _RTL.search(riga) else None
    if not (python and c == "\u200b") and not _zw_legittimo(testo, i, c):
        return "invisibili"
    return None


def _trovati_invisibili(testo: str, python: bool) -> dict[str, list[int]]:
    """tipo -> righe (una per carattere o fila trovata)."""
    trovati: dict[str, list[int]] = {}
    coperti = _tag_e_selettori(testo, trovati)
    for m in _SOSPETTI.finditer(testo):
        i, c = m.start(), m.group()
        if i in coperti or "\ufe00" <= c <= "\ufe0f" or c >= "\U000e0000":
            continue
        tipo = _tipo_sospetto(testo, i, c, python)
        if tipo:
            trovati.setdefault(tipo, []).append(_riga_di(testo, i))
    return trovati


def _invisibili(rel: str, testo: str, istruzioni: bool, codice: bool, python: bool) -> list[Finding]:
    out: list[Finding] = []
    trovati = _trovati_invisibili(testo, python)
    dove = M_("nelle istruzioni per l'AI") if istruzioni else M_("nel codice") if codice else M_("nel file")
    for tipo, (sev_codice, sev_ai, sev_altro), testo_msg in _TIPI:
        righe = trovati.get(tipo)
        if not righe:
            continue
        diverse = sorted(set(righe))
        elenco = ", ".join(str(r) for r in diverse[:6]) + (" ..." if len(diverse) > 6 else "")
        sev = sev_ai if istruzioni else sev_codice if codice else sev_altro
        msg = testo_msg(len(righe), dove, elenco, len(diverse) == 1)
        out.append(_f(tipo, msg, rel, min(righe), sev, cwe="CWE-1427" if istruzioni and tipo != "bidi" else "CWE-1007"))
    return out


# I messaggi: (quanti caratteri, dove, elenco delle righe, una riga sola). L'italiano resta com'era anche al
# singolare ("1 caratteri", "righe 3"); l'inglese distingue singolare e plurale con modelli diversi: "1" scritto nel
# modello per un carattere solo, il segnaposto {riga} invece di {righe} per una riga sola.
def _msg_bidi(n: int, dove, righe: str, una_riga: bool):
    if n == 1:
        return M_("1 caratteri che invertono la direzione del testo {dove} (righe {riga}): cio' che si legge "
                  "nell'editor non e' cio' che il programma esegue o che l'AI riceve (Trojan Source)",
                  dove=dove, riga=righe)
    if una_riga:
        return M_("{n} caratteri che invertono la direzione del testo {dove} (righe {riga}): cio' che si legge "
                  "nell'editor non e' cio' che il programma esegue o che l'AI riceve (Trojan Source)",
                  n=n, dove=dove, riga=righe)
    return M_("{n} caratteri che invertono la direzione del testo {dove} (righe {righe}): cio' che si legge "
              "nell'editor non e' cio' che il programma esegue o che l'AI riceve (Trojan Source)",
              n=n, dove=dove, righe=righe)


def _msg_invisibili(n: int, dove, righe: str, una_riga: bool):
    if n == 1:
        return M_("1 caratteri invisibili {dove} (righe {riga}): due nomi o due testi sembrano uguali ma non lo "
                  "sono, o nascondono parole a chi legge", dove=dove, riga=righe)
    if una_riga:
        return M_("{n} caratteri invisibili {dove} (righe {riga}): due nomi o due testi sembrano uguali ma non lo "
                  "sono, o nascondono parole a chi legge", n=n, dove=dove, riga=righe)
    return M_("{n} caratteri invisibili {dove} (righe {righe}): due nomi o due testi sembrano uguali ma non lo "
              "sono, o nascondono parole a chi legge", n=n, dove=dove, righe=righe)


def _msg_tag(n: int, dove, righe: str, una_riga: bool):
    if una_riga:
        return M_("caratteri «tag» invisibili {dove} (righe {riga}): contengono un testo che non si vede ma che "
                  "un assistente AI legge e puo' seguire come un ordine", dove=dove, riga=righe)
    return M_("caratteri «tag» invisibili {dove} (righe {righe}): contengono un testo che non si vede ma che "
              "un assistente AI legge e puo' seguire come un ordine", dove=dove, righe=righe)


def _msg_selettori(n: int, dove, righe: str, una_riga: bool):
    if una_riga:
        return M_("una lunga fila di selettori di variante {dove} (righe {riga}): non si vedono e possono "
                  "contenere dati o codice nascosti, decodificati da un'altra parte del programma",
                  dove=dove, riga=righe)
    return M_("una lunga fila di selettori di variante {dove} (righe {righe}): non si vedono e possono "
              "contenere dati o codice nascosti, decodificati da un'altra parte del programma", dove=dove, righe=righe)


H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW
# tipo, gravita' (nel codice, nelle istruzioni per l'AI, negli altri file), messaggio
_TIPI = [
    ("bidi", (H, H, M), _msg_bidi),
    ("invisibili", (M, H, L), _msg_invisibili),
    ("tag", (H, H, H), _msg_tag),
    ("selettori", (H, H, H), _msg_selettori),
]


def _conflitti(rel: str, testo: str, suffisso: str) -> list[Finding]:
    recinti = [m.start() for m in _RECINTO.finditer(testo)] if suffisso in (".md", ".mdx", ".markdown", ".rst") else []
    out: list[Finding] = []
    for m in _CONFLITTO.finditer(testo):
        if sum(1 for r in recinti if r < m.start()) % 2:
            continue  # dentro un blocco di codice di un documento: un esempio
        out.append(_f("conflitto-git", M_("marcatori di un conflitto di git rimasti nel file (<<<<<<<, =======, "
                                         ">>>>>>>): due versioni sono ancora una dentro l'altra, il file non si "
                                         "compila o non si legge come previsto"),
                      rel, testo.count("\n", 0, m.start()) + 1, Severity.MEDIUM, Category.BUG, "CWE-1164"))
    return out


class Testo(Tool):
    name = "testo"
    description = (N_("Interno: caratteri invisibili o che invertono il testo (Trojan Source, testo nascosto per l'AI) e "
                   "conflitti di git rimasti, in ogni file di testo"))
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(di_testo(f) for f in ctx.files), tr("nessun file di testo")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if di_testo(f)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        plugin = radici_plugin(ctx.files)
        file = [f for f in ctx.scan_files if di_testo(f) and PurePosixPath(f).name not in _LOCKFILE]
        for rel in file:
            testo = leggi(ctx.root / rel)
            if testo:
                out += analizza(rel, testo, file_istruzioni(rel, plugin))
        return out, tr("{n} file", n=len(file))


_LOCKFILE = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock", "poetry.lock", "uv.lock", "bun.lock",
             "composer.lock", "Gemfile.lock", "npm-shrinkwrap.json"}
