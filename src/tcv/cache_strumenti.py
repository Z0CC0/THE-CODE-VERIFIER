"""Le cartelle di lavoro che clippy e mypy tengono fra una scansione e l'altra.

Senza, ogni scansione ricomincia da zero: clippy ricompila tutte le dipendenze (su THE-QUANT desktop/ da 2 a 3
minuti e fino a 6 GB di memoria), mypy rilegge e ricontrolla ogni modulo. Una cartella per strumento e per progetto
in luoghi.cache()/lavoro-strumenti/<strumento>/<nome>-<impronta del percorso>; per ogni strumento un tetto di spazio
(TETTI): oltre, si cancellano le cartelle usate meno di recente, mai quella appena usata ne' una usata nelle ultime
IN_USO_ORE (forse c'e' una scansione in corso). `tcv dottore` dice quanto occupano, `tcv dottore --svuota-cache` le
cancella.

Solo per i progetti fidati e con la cache accesa: con --untrusted (clippy non parte, mypy si') e con --no-cache la
cartella resta quella provvisoria della scansione, cancellata alla fine, come prima.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import time
from pathlib import Path

from tcv import luoghi

MIB = 1024 ** 2
GIB = 1024 ** 3
TETTI = {"clippy": 2 * GIB, "mypy": 512 * MIB}
IN_USO_ORE = 2
SEGNO = ".tcv-usata"  # in ogni cartella: il percorso del progetto; la data dice quando e' stata usata l'ultima volta


def radice() -> Path:
    return luoghi.cache() / "lavoro-strumenti"


def _nome(progetto: Path) -> tuple[str, str]:
    vero = os.path.normcase(os.path.realpath(progetto))
    impronta = hashlib.sha256(vero.encode("utf-8", "surrogateescape")).hexdigest()[:12]
    nome = "".join(c if c.isalnum() or c in "-_." else "_" for c in Path(vero).name)[:40].strip(".") or "progetto"
    return f"{nome}-{impronta}", vero


def cartella(strumento: str, progetto: Path) -> Path:
    """La cartella di `strumento` per `progetto`, creata se manca e segnata come usata adesso."""
    nome, vero = _nome(progetto)
    dove = radice() / strumento / nome
    dove.mkdir(parents=True, exist_ok=True)
    (dove / SEGNO).write_text(vero, encoding="utf-8")
    return dove


def per_scansione(strumento: str, ctx, cfg, provvisoria: Path) -> tuple[Path, bool]:
    """(cartella da dare allo strumento, se e' quella stabile). La provvisoria con un progetto non fidato (un
    progetto non decide cosa resta nelle cartelle di TCV), con la cache spenta o se la cartella stabile non si crea."""
    if cfg.untrusted or not cfg.cache_enabled:
        return provvisoria, False
    try:
        return cartella(strumento, ctx.root), True
    except OSError:
        return provvisoria, False


def dimensione(dove: Path) -> int:
    totale = 0
    for cartella_, _, file in os.walk(dove):
        for nome in file:
            try:
                totale += os.lstat(os.path.join(cartella_, nome)).st_size
            except OSError:
                continue
    return totale


def _ultimo_uso(dove: Path) -> float:
    for p in (dove / SEGNO, dove):
        try:
            return p.stat().st_mtime
        except OSError:
            continue
    return 0.0


def _cartelle(strumento: str) -> list[Path]:
    base = radice() / strumento
    try:
        return [d for d in base.iterdir() if d.is_dir() and not d.is_symlink() and (d / SEGNO).is_file()]
    except OSError:
        return []


def rispetta_tetto(strumento: str, tenere: Path | None = None) -> list[Path]:
    """Cancella le cartelle di `strumento` usate meno di recente finche' lo spazio torna sotto il tetto. Restano
    sempre `tenere` (quella appena usata: senza, la prossima scansione ricomincerebbe da zero) e quelle usate nelle
    ultime IN_USO_ORE. Restituisce le cartelle cancellate."""
    tetto = TETTI.get(strumento)
    if not tetto:
        return []
    voci = [(_ultimo_uso(d), d, dimensione(d)) for d in _cartelle(strumento)]
    totale = sum(peso for _, _, peso in voci)
    adesso = time.time()
    tolte = []
    for quando, dove, peso in sorted(voci, key=lambda v: v[0]):
        if totale <= tetto:
            break
        if (tenere is not None and dove.resolve() == tenere.resolve()) or adesso - quando < IN_USO_ORE * 3600:
            continue
        shutil.rmtree(dove, ignore_errors=True)
        if not dove.exists():
            totale -= peso
            tolte.append(dove)
    return tolte


def occupazione() -> dict[str, tuple[int, int]]:
    """Strumento -> (byte, cartelle), per `tcv dottore`."""
    out = {}
    for strumento in TETTI:
        cartelle = _cartelle(strumento)
        out[strumento] = (sum(dimensione(d) for d in cartelle), len(cartelle))
    return out


def svuota() -> int:
    """Cancella tutte le cartelle di lavoro degli strumenti (solo quelle con il segno di TCV) e le versioni dei
    programmi ricordate. Restituisce i byte liberati."""
    liberati = 0
    for strumento in TETTI:
        for dove in _cartelle(strumento):
            peso = dimensione(dove)
            shutil.rmtree(dove, ignore_errors=True)
            if not dove.exists():
                liberati += peso
    versioni = luoghi.cache() / "versioni.json"
    try:
        liberati += versioni.stat().st_size
        versioni.unlink()
    except OSError:
        pass
    return liberati


def leggibile(byte: int) -> str:
    if byte >= GIB:
        return f"{byte / GIB:.1f} GB"
    if byte >= MIB:
        return f"{byte / MIB:.0f} MB"
    return f"{byte / 1024:.0f} KB"
