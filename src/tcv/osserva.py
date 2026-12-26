"""`tcv scan --watch`: riverifica i file man mano che cambiano.

Niente dipendenze nuove: ogni tanto (2 secondi) si guardano data e dimensione dei file del progetto; quando
qualcosa cambia, si aspetta che smetta di cambiare e si verificano solo i file toccati, solo con gli strumenti
veloci. Si ferma con Ctrl+C.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path

from tcv.context import DEFAULT_EXCLUDED_DIRS
from tcv.hooks import FAST_TOOLS
from tcv.letture import collegamento
from tcv.lingua import messaggio_di, tr

INTERVALLO = 2.0
MAX_FILE = 50_000   # oltre, il progetto e' troppo grande per guardarlo ogni pochi secondi
ESCLUSE = set(DEFAULT_EXCLUDED_DIRS) | {"tcv-report", ".tcv-cache"}


def impronte(root: Path) -> dict[str, tuple[int, int]]:
    """Percorso relativo -> (data di modifica in ns, dimensione), senza le cartelle che TCV salta sempre."""
    out: dict[str, tuple[int, int]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames  # le junction portano fuori dal progetto o lo ripetono
                       if d not in ESCLUSE and not collegamento(os.path.join(dirpath, d))]
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        for nome in filenames:
            if nome.startswith(".tcv-") or nome == "events.jsonl":
                continue  # i file che TCV stesso scrive non sono modifiche del progetto
            try:
                st = os.stat(os.path.join(dirpath, nome))
            except OSError:
                continue
            out[nome if rel_dir == "." else f"{rel_dir}/{nome}"] = (st.st_mtime_ns, st.st_size)
            if len(out) > MAX_FILE:
                raise ValueError(tr("piu' di {n} file: troppi da guardare ogni pochi secondi", n=MAX_FILE))
    return out


def differenze(prima: dict, dopo: dict) -> tuple[list[str], list[str]]:
    """(cambiati o nuovi, cancellati)."""
    cambiati = sorted(k for k, v in dopo.items() if prima.get(k) != v)
    cancellati = sorted(k for k in prima if k not in dopo)
    return cambiati, cancellati


def _riga(f) -> str:
    """Una riga per risultato. Il comando suggerito e' la pagina della regola (`tcv regola`), che non ha bisogno di un
    report: il watch non scrive tcv-report/report.json, quindi `tcv spiega <id>` non troverebbe il risultato."""
    from tcv import pagine
    dove = f"{f.path}:{f.line}" if f.line else str(f.path or "-")
    msg = " ".join(messaggio_di(f).split())[:140]
    pagina = pagine.trova(f.tool, f.rule_id)
    return f"  {f.severity.value:<8} {dove}  {msg}  ({f.tool} {f.rule_id})" + (f"  tcv regola {pagina['id']}"
                                                                              if pagina else "")


def osserva(root: Path, strumenti: list[str] | None = None, intervallo: float = INTERVALLO,
            stampa: Callable[[str], None] = print, dormi: Callable[[float], None] = time.sleep,
            giri: int | None = None, untrusted: bool = False) -> int:
    """Guarda il progetto e riverifica i file toccati. `giri` (per i collaudi) ferma dopo tanti controlli.
    Restituisce quante verifiche ha fatto."""
    from tcv.engine import scan
    from tcv.models import Status
    root = Path(root).resolve()
    strumenti = strumenti or FAST_TOOLS.split(",")
    stato = impronte(root)
    stampa(tr("Guardo {cartella} ({n} file) ogni {intervallo:g} secondi, con {strumenti}. Ctrl+C per fermare.",
              cartella=root, n=len(stato), intervallo=intervallo, strumenti=", ".join(strumenti)))
    verifiche = 0
    n = 0
    while giri is None or n < giri:
        n += 1
        dormi(intervallo)
        nuovo = impronte(root)
        cambiati, cancellati = differenze(stato, nuovo)
        if not cambiati and not cancellati:
            continue
        nuovo = _fermo(root, nuovo, intervallo, dormi)
        cambiati, cancellati = differenze(stato, nuovo)
        stato = nuovo
        for c in cancellati:
            stampa(tr("- {file} cancellato", file=c))
        if not cambiati:
            continue
        stampa(tr("{ora} cambiati: {file}", ora=time.strftime("%H:%M:%S"), file=", ".join(cambiati[:8]))
               + (tr(" e altri {n}", n=len(cambiati) - 8) if len(cambiati) > 8 else ""))
        try:
            result = scan(root, only=strumenti, files=cambiati, cache=False, untrusted=untrusted)
        except (OSError, ValueError) as exc:
            stampa(tr("  verifica non riuscita: {errore}", errore=exc))
            continue
        verifiche += 1
        _stampa_risultati([f for f in result.findings if f.status == Status.ACTIVE], stampa)
    return verifiche


def _fermo(root: Path, nuovo: dict, intervallo: float, dormi: Callable[[float], None]) -> dict:
    """Aspetta che il salvataggio finisca (un editor scrive a pezzi), al massimo qualche giro."""
    for _ in range(3):
        dormi(min(intervallo, 0.5))
        ancora = impronte(root)
        if ancora == nuovo:
            break
        nuovo = ancora
    return nuovo


def _stampa_risultati(attivi: list, stampa: Callable[[str], None]) -> None:
    if not attivi:
        stampa(tr("  niente da segnalare"))
        return
    stampa(tr("  {n} risultati:", n=len(attivi)))
    for f in attivi[:20]:
        stampa(_riga(f))
    if len(attivi) > 20:
        stampa(tr("  ... e altri {n}", n=len(attivi) - 20))
