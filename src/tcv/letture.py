"""Leggere i file del progetto come sono davvero, senza saltarne nessuno in silenzio.

- Codifica: un file che comincia con un BOM si legge nella sua codifica (UTF-8 con BOM, UTF-16, UTF-32). Windows
  PowerShell 5.1 scrive in UTF-16 con `>` (`pip freeze > requirements.txt`): letto come UTF-8 sembra un file binario
  o diventa testo illeggibile.
- Percorsi lunghi: su Windows, con `LongPathsEnabled = 0` (il valore predefinito), un programma non apre un file il cui
  percorso arriva a 260 caratteri, a meno di chiederlo con il prefisso `\\\\?\\`. TCV lo aggiunge alle sue letture
  (`percorso_lungo`, e la radice del progetto in `tcv.context`); gli strumenti esterni di solito no, e il report lo
  dice.
- Collegamenti: una junction o un link simbolico porta fuori dal progetto (o dentro se stesso, all'infinito): le
  cartelle per cui `collegamento()` e' vero non si seguono.
- Sintassi Python: `albero_python` dice perche' un file non si legge come Python (di solito e' scritto per un Python
  piu' nuovo di quello con cui gira TCV), cosi' lo strumento che lo salta lo puo' dire.
"""

from __future__ import annotations

import ast
import codecs
import os
import re
import stat
import sys
from pathlib import Path

MAX_PATH = 260         # Windows: da qui in su un programma senza prefisso \\?\ non apre il file (zero finale compreso)
SOGLIA_PREFISSO = 248  # TCV aggiunge il prefisso da qui in su: 248 e' gia' il limite per le cartelle
PREFISSO = "\\\\?\\"
_BOM = ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF8, "utf-8-sig"),
        (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))
INIZIO_BINARIO = 4096  # uno zero nei primi byte, senza un BOM UTF-16/32, vuol dire file binario


def codifica_bom(inizio: bytes) -> str | None:
    """La codifica annunciata dal BOM all'inizio dei byte (utf-8-sig, utf-16, utf-32), o None se non c'e'."""
    for bom, nome in _BOM:  # UTF-32 LE prima di UTF-16 LE: comincia con gli stessi due byte
        if inizio.startswith(bom):
            return nome
    return None


def multibyte(inizio: bytes) -> bool:
    """I byte cominciano con il BOM di UTF-16 o UTF-32 (codifiche che molti strumenti non leggono)?"""
    return codifica_bom(inizio) in ("utf-16", "utf-32")


def binario(raw: bytes) -> bool:
    """Uno zero nei primi byte e nessun BOM UTF-16/32: un file binario, non testo."""
    return b"\0" in raw[:INIZIO_BINARIO] and not multibyte(raw)


def decodifica(raw: bytes) -> str:
    """Il testo dei byte: nella codifica del BOM se c'e', altrimenti UTF-8 (i byte non validi diventano U+FFFD)."""
    return raw.decode(codifica_bom(raw) or "utf-8", errors="replace")


def cifre(testo) -> bool:
    """Solo le cifre 0-9. `str.isdigit()` accetta anche «²», «³» e le cifre di altri alfabeti: `int()` poi rifiuta
    le prime (una traccia Python invece di un errore) e legge le seconde come numeri."""
    return isinstance(testo, str) and testo.isascii() and testo.isdigit()


_A_CAPO = re.compile(r"\r\n|\r|\n")


def righe(testo: str) -> list[str]:
    """Come `str.splitlines()`, ma a capo solo con \\n, \\r\\n o \\r, come contano le righe Python (ast), i compilatori e
    gli strumenti esterni. `splitlines()` divide anche su \\x0b, \\x0c, \\x1c-\\x1e, \\x85, U+2028 e U+2029: un solo
    carattere cosi' in un file spostava di una riga estratti, soppressioni e correzioni da li' in poi, e una correzione
    riscritta con \\n lo trasformava in un a capo."""
    if not testo:
        return []
    parti = _A_CAPO.split(testo)
    if parti[-1] == "":
        parti.pop()
    return parti


def leggi_testo(path: str | os.PathLike, max_bytes: int | None = None) -> str | None:
    """Il testo di un file, riconoscendo il BOM; None se non si apre, se supera `max_bytes` o se e' binario."""
    p = percorso_lungo(path)
    try:
        if max_bytes is not None and os.stat(p).st_size > max_bytes:
            return None
        with open(p, "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    return None if binario(raw) else decodifica(raw)


def leggi_come_testo(path: str | os.PathLike) -> str:
    """Come `Path.read_text(encoding="utf-8", errors="replace")` (a capo \\r\\n e \\r diventano \\n; OSError se il
    file non si apre), ma nella codifica del BOM se c'e' e anche oltre i 260 caratteri di percorso."""
    with open(percorso_lungo(path), "rb") as fh:
        raw = fh.read()
    return decodifica(raw).replace("\r\n", "\n").replace("\r", "\n")


# ---------------------------------------------------------------- percorsi lunghi di Windows
def windows() -> bool:
    return os.name == "nt"


def percorso_lungo(path: str | os.PathLike, sempre: bool = False) -> str:
    """Il percorso da dare a open/stat/scandir: su Windows, se e' assoluto e lungo (o con `sempre`), con il prefisso
    \\\\?\\, che toglie il limite dei 260 caratteri. Altrimenti cosi' com'e'."""
    s = os.fspath(path)
    corto = len(s) < SOGLIA_PREFISSO and not sempre
    if not windows() or corto or s.startswith(PREFISSO) or not os.path.isabs(s):
        return s
    s = os.path.normpath(s)  # con il prefisso Windows non toglie piu' "." e ".." e non accetta "/"
    return PREFISSO + "UNC\\" + s[2:] if s.startswith("\\\\") else PREFISSO + s


def senza_prefisso(s: str) -> str:
    """Il percorso senza il prefisso \\\\?\\ (per mostrarlo o per confrontarlo con la radice del progetto)."""
    if s.startswith(PREFISSO + "UNC\\"):
        return "\\\\" + s[len(PREFISSO) + 4:]
    return s[len(PREFISSO):] if s.startswith(PREFISSO) else s


def oltre_il_limite(path: str | os.PathLike) -> bool:
    """Il percorso (senza prefisso) arriva a 260 caratteri: senza percorsi lunghi attivi i programmi non lo aprono."""
    return windows() and len(senza_prefisso(os.fspath(path))) >= MAX_PATH


def percorsi_lunghi_attivi() -> bool:
    """Windows ha i percorsi lunghi attivi (LongPathsEnabled = 1)? Fuori da Windows: sempre si'."""
    if not windows():
        return True
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as chiave:
            valore, _ = winreg.QueryValueEx(chiave, "LongPathsEnabled")
        return int(valore) == 1
    except (OSError, ValueError, TypeError):
        return False


# ---------------------------------------------------------------- collegamenti
def collegamento(path: str | os.PathLike) -> bool:
    """Una junction o un link simbolico (cartella o file). Le junction si creano senza privilegi su Windows
    (`mklink /J`) e `os.walk` le segue: per TCV non fanno parte del progetto."""
    try:
        info = os.lstat(percorso_lungo(path))
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode):
        return True
    return getattr(info, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)


def punto_di_rianalisi(path: str | os.PathLike) -> bool:
    """Su Windows: la cartella e' un punto di rianalisi qualsiasi (junction, link, ma anche file di OneDrive)."""
    try:
        info = os.lstat(percorso_lungo(path))
    except OSError:
        return False
    return bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def destinazione(path: str | os.PathLike) -> str:
    """Dove porta un collegamento (il percorso vero), o "" se non si sa."""
    try:
        return senza_prefisso(os.path.realpath(percorso_lungo(path)))
    except (OSError, ValueError):
        return ""


def dentro(path: str, radice_vera: str) -> bool:
    """Il percorso vero `path` e' la radice o sta sotto di lei (confronto senza maiuscole su Windows)."""
    a, b = os.path.normcase(senza_prefisso(path)), os.path.normcase(senza_prefisso(radice_vera))
    return a == b or a.startswith(b.rstrip("\\/") + os.sep)


# ---------------------------------------------------------------- sintassi Python
def versione_python() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}"


def albero_python(testo: str) -> tuple[ast.Module | None, int | None]:
    """(albero, None) se il testo si legge come Python con l'interprete di TCV, altrimenti (None, riga dell'errore)."""
    try:
        return ast.parse(testo), None
    except SyntaxError as exc:
        return None, exc.lineno
    except (ValueError, RecursionError, MemoryError):
        return None, None
