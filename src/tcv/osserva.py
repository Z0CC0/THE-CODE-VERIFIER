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

INTERVALLO = 2.0
MAX_FILE = 50_000   # oltre, il progetto e' troppo grande per guardarlo ogni pochi secondi
ESCLUSE = set(DEFAULT_EXCLUDED_DIRS) | {"tcv-report", ".tcv-cache"}


def impronte(root: Path) -> dict[str, tuple[int, int]]:
    """Percorso relativo -> (data di modifica in ns, dimensione), senza le cartelle che TCV salta sempre."""
    out: dict[str, tuple[int, int]] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ESCLUSE]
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
                raise ValueError(f"piu' di {MAX_FILE} file: troppi da guardare ogni pochi secondi")
    return out


def differenze(prima: dict, dopo: dict) -> tuple[list[str], list[str]]:
    """(cambiati o nuovi, cancellati)."""
    cambiati = sorted(k for k, v in dopo.items() if prima.get(k) != v)
    cancellati = sorted(k for k in prima if k not in dopo)
    return cambiati, cancellati


def _riga(f) -> str:
    dove = f"{f.path}:{f.line}" if f.line else str(f.path or "-")
    msg = " ".join(str(f.message).split())[:140]
    return f"  {f.severity.value:<8} {dove}  {msg}  ({f.tool} {f.rule_id})  tcv spiega {f.fingerprint[:8]}"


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
    stampa(f"Guardo {root} ({len(stato)} file) ogni {intervallo:g} secondi, con {', '.join(strumenti)}. "
           "Ctrl+C per fermare.")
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
            stampa(f"- {c} cancellato")
        if not cambiati:
            continue
        stampa(f"{time.strftime('%H:%M:%S')} cambiati: {', '.join(cambiati[:8])}"
               + (f" e altri {len(cambiati) - 8}" if len(cambiati) > 8 else ""))
        try:
            result = scan(root, only=strumenti, files=cambiati, cache=False, untrusted=untrusted)
        except (OSError, ValueError) as exc:
            stampa(f"  verifica non riuscita: {exc}")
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
        stampa("  niente da segnalare")
        return
    stampa(f"  {len(attivi)} risultati:")
    for f in attivi[:20]:
        stampa(_riga(f))
    if len(attivi) > 20:
        stampa(f"  ... e altri {len(attivi) - 20}")
