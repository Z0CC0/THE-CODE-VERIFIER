"""Progetti non fidati (`--untrusted`, pull request da fork): cio' che sta nel repository non decide cosa si vede.

Una pull request potrebbe aggiungere un commento `tcv: ignore` sopra il proprio problema, scriverne il verdetto
«falso positivo» in `.tcv-reviews.json` o cambiare `.tcv.toml` (esclusioni, soglia, soppressioni). Con
`--untrusted`:

- la configurazione viene dal ramo di destinazione (`--config-base RIF`, o il riferimento di `--changed`), o da
  un file indicato, o dalla base comune di TCV (vedi `config.fonte_fidata`); il `.tcv.toml` del progetto vale
  solo se non e' nel repository (scritto qui da chi usa TCV);
- un commento `tcv: ignore` vale solo se la stessa riga c'era gia' nel file del ramo di destinazione;
- i verdetti valgono se vengono dal ramo di destinazione o da un `.tcv-reviews.json` fuori dal repository;
- `--require strumento,...` fa fallire la verifica se uno strumento richiesto non gira.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from tcv.config import testo_in_git, tracciato

NOME_VERDETTI = ".tcv-reviews.json"


def commenti_fidati(root: Path, rif: str | None) -> Callable[[str | None, str], bool]:
    """Una funzione (file, riga) -> il commento c'era gia' nel ramo di destinazione? Senza riferimento: mai."""
    righe: dict[str, set[str]] = {}

    def fidato(percorso: str | None, riga: str) -> bool:
        if not rif or not percorso:
            return False
        if percorso not in righe:
            try:
                testo = testo_in_git(root, rif, percorso)
            except ValueError:
                testo = None
            righe[percorso] = {r.strip() for r in (testo or "").splitlines()}
        return riga.strip() in righe[percorso]
    return fidato


def verdetti_fidati(root: Path, rif: str | None) -> tuple[dict[str, dict], str]:
    """I verdetti da usare per un progetto non fidato e da dove vengono."""
    import json

    from tcv.review import load_reviews
    if rif:
        try:
            testo = testo_in_git(root, rif, NOME_VERDETTI)
        except ValueError:
            testo = None
        if not testo:
            return {}, f"nessun verdetto nel riferimento {rif}"
        try:
            data = json.loads(testo)
        except ValueError:
            return {}, f"{NOME_VERDETTI} del riferimento {rif} non si legge"
        return ({r["fingerprint"]: r for r in data.get("reviews", []) if isinstance(r, dict) and r.get("fingerprint")}
                if isinstance(data, dict) else {}), f"i verdetti del riferimento {rif}"
    if (root / NOME_VERDETTI).is_file() and tracciato(root, NOME_VERDETTI) is False:
        try:
            return load_reviews(root), f"{NOME_VERDETTI} scritto qui (non e' nel repository)"
        except ValueError:
            return {}, f"{NOME_VERDETTI} non si legge"
    if (root / NOME_VERDETTI).is_file():
        return {}, f"{NOME_VERDETTI} del progetto non usato (e' nel repository)"
    return {}, ""


def requisiti_mancanti(runs, richiesti: list[str]) -> list[str]:
    """Gli strumenti richiesti che non hanno girato davvero (mancanti, falliti, saltati o non lanciati)."""
    stato = {r.name: r for r in runs}
    out = []
    for nome in richiesti:
        r = stato.get(nome)
        if r is None:
            out.append(f"{nome}: non lanciato")
        elif r.state.value != "ok":
            out.append(f"{nome}: {r.state.value}" + (f" ({r.detail[:120]})" if r.detail else ""))
    return out
