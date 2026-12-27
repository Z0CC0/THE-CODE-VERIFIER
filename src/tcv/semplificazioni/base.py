"""I pezzi comuni a tutte le lingue: la proposta, i livelli, il limite di lunghezza delle righe del progetto.

Una proposta e' un cambio di righe intere: le righe `inizio`..`fine` diventano `dopo`. Le righe risparmiate si contano
sul «dopo» gia' impaginato, con i commenti che c'erano nel blocco riportati sopra.
"""

from __future__ import annotations

import configparser
import re
import tomllib
from dataclasses import dataclass, field

from tcv.lingua import Testo
from tcv.letture import leggi_testo

SAFE, CHECK, IDEA = "safe", "check", "idea"
LIVELLI = (SAFE, CHECK, IDEA)

LIMITE = 120        # lunghezza massima di una riga del «dopo» se il progetto non dice la sua
RISPARMIO = 3       # righe nette da togliere perche' valga la pena parlarne ([semplifica] min_saved)
MAX_LOGICI = 3      # operatori logici (and, or) in una condizione sola: oltre si legge peggio

# Un commento cosi' parla a uno strumento e vale per la sua riga: spostarlo ne cambia il senso.
COMMENTI_COMANDO = re.compile(r"\b(?:noqa|nosec|pragma|pylint|mypy|pyright|nosemgrep|noinspection|istanbul|c8|"
                              r"prettier-ignore|biome-ignore)\b|\btype\s*:|\bfmt\s*:|\btcv\s*:|eslint-|@ts-", re.I)


@dataclass
class Proposta:
    """Una riscrittura piu' corta delle righe inizio..fine di un file."""

    regola: str
    inizio: int
    fine: int
    prima: str
    dopo: str | None
    risparmio: int
    messaggio: Testo
    livello: str = SAFE
    rischio: Testo | None = None
    importa: list[str] = field(default_factory=list)  # righe di import che il «dopo» richiede e il file non ha
    posti: list[tuple[str, int, int]] = field(default_factory=list)  # solo per le gemelle: tutte le copie


def tutti_insieme(rischi: list[Testo | None]) -> Testo | None:
    """I rischi di una riscrittura in un testo solo: chi legge deve controllarli tutti, non il primo."""
    veri = [r for r in rischi if r is not None]
    tutto = veri[0] if veri else None
    for r in veri[1:]:
        tutto = tutto + "; " + r
    return tutto


def numero_righe(testo: str) -> int:
    return testo.count("\n") + 1


def senza_sovrapposte(proposte: list[Proposta]) -> list[Proposta]:
    """Fra le proposte che toccano le stesse righe resta quella che ne toglie di piu'; in ordine di riga."""
    tenute: list[Proposta] = []
    for p in sorted(proposte, key=lambda p: (-p.risparmio, p.inizio, p.regola)):
        if all(p.fine < q.inizio or p.inizio > q.fine for q in tenute):
            tenute.append(p)
    return sorted(tenute, key=lambda p: p.inizio)


# ---------------------------------------------------------------- lunghezza delle righe
def _intero(valore) -> int | None:
    try:
        n = int(valore)
    except (TypeError, ValueError):
        return None
    return n if 40 <= n <= 400 else None


def _da_pyproject(testo: str) -> int | None:
    try:
        strumenti = tomllib.loads(testo).get("tool") or {}
    except tomllib.TOMLDecodeError:
        return None
    for nome in ("ruff", "black"):
        voce = strumenti.get(nome)
        n = _intero(voce.get("line-length")) if isinstance(voce, dict) else None
        if n:
            return n
    return None


def _da_ini(testo: str) -> int | None:
    ini = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        ini.read_string(testo)
    except configparser.Error:
        return None
    for sezione in ("flake8", "pycodestyle"):
        n = _intero(ini.get(sezione, "max-line-length", fallback=None))
        if n:
            return n
    return None


def _da_editorconfig(testo: str) -> int | None:
    m = re.search(r"^\s*max_line_length\s*=\s*(\d+)", testo, re.M | re.I)
    return _intero(m.group(1)) if m else None


def _da_ruff(testo: str) -> int | None:
    try:
        return _intero(tomllib.loads(testo).get("line-length"))
    except tomllib.TOMLDecodeError:
        return None


def _da_prettier(testo: str) -> int | None:
    m = re.search(r"""["']?printWidth["']?\s*:\s*(\d+)""", testo)
    return _intero(m.group(1)) if m else None


_LIMITI_PYTHON = (("ruff.toml", _da_ruff), (".ruff.toml", _da_ruff), ("pyproject.toml", _da_pyproject),
                  ("setup.cfg", _da_ini), (".flake8", _da_ini), ("tox.ini", _da_ini),
                  (".editorconfig", _da_editorconfig))
_LIMITI_JS = ((".prettierrc", _da_prettier), (".prettierrc.json", _da_prettier), ("package.json", _da_prettier),
              (".editorconfig", _da_editorconfig))


def limite_righe(ctx, linguaggio: str = "python") -> int:
    """La lunghezza massima delle righe scelta dal progetto (nella sua cartella principale), se no 120."""
    presenti = set(ctx.files)
    for nome, leggi in _LIMITI_PYTHON if linguaggio == "python" else _LIMITI_JS:
        testo = leggi_testo(ctx.root / nome) if nome in presenti else None
        n = leggi(testo) if testo else None
        if n:
            return n
    return LIMITE
