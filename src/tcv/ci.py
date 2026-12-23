"""`tcv ci installa`: THE CODE VERIFIER nella CI di GitHub di un progetto.

Scrive `.github/workflows/tcv.yml` nel progetto: a ogni push e pull request TCV
controlla le modifiche (solo i file cambiati), ogni lunedi' tutto il progetto
(vulnerabilita' nuove nelle dipendenze), e a mano quando si vuole. Il riepilogo va
nella pagina del job e nei commenti delle pull request, il report completo
nell'artifact, i risultati nella scheda Security se il repository la ha.

L'azione e' bloccata allo SHA del commit della versione di TCV (come vuole la
regola unpinned-action), con la versione in un commento. Il repository di TCV e'
privato: lo possono usare solo i repository privati dello stesso proprietario.
"""

from __future__ import annotations

from pathlib import Path

from tcv import __version__

REPO = "Z0CC0/THE-CODE-VERIFIER"
CHECKOUT = "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5"
PERCORSO = ".github/workflows/tcv.yml"
SEGNO = "# Scritto da THE CODE VERIFIER (tcv ci installa)"
GRAVITA = ("", "critical", "high", "medium", "low")
ZERI = "0" * 40


def riferimento(sha: str | None) -> str:
    """`Z0CC0/THE-CODE-VERIFIER@<sha> # v<versione>`, o il tag se lo SHA non si e' potuto chiedere."""
    return f"{REPO}@{sha} # v{__version__}" if sha else f"{REPO}@v{__version__}"


def testo(sha: str | None, fail_on: str = "") -> str:
    soglia = f"\n          fail-on: {fail_on}" if fail_on else ""
    return f"""{SEGNO} {__version__}.
# Per aggiornarlo: tcv ci installa . (sostituisce questo file).
name: THE CODE VERIFIER

on:
  push:
  pull_request:
  schedule:
    - cron: "17 6 * * 1"   # ogni lunedi': tutto il progetto, anche le vulnerabilita' nuove
  workflow_dispatch:

permissions:
  contents: read
  pull-requests: write     # il commento con il riepilogo
  security-events: write   # la scheda Security, dove c'e'

concurrency:
  group: tcv-${{{{ github.ref }}}}
  cancel-in-progress: true

jobs:
  tcv:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: {CHECKOUT}
        with:
          fetch-depth: 0
          persist-credentials: false   # il token non resta nella cartella mentre gira l'analisi
      - uses: {riferimento(sha)}
        with:
          # pull request: i file cambiati rispetto alla base; push: rispetto al push prima; il resto: tutto
          changed: ${{{{ github.event_name == 'pull_request' && github.event.pull_request.base.sha || (github.event_name == 'push' && github.event.before != '{ZERI}' && github.event.before) || '' }}}}
          untrusted: ${{{{ github.event.pull_request.head.repo.fork == true }}}}{soglia}
"""


def stato(root: Path) -> dict:
    path = root / PERCORSO
    if not path.is_file():
        return {"installato": False, "file": PERCORSO}
    t = path.read_text(encoding="utf-8", errors="replace")
    versione = t.split(SEGNO, 1)[1].split(".\n", 1)[0].strip() if SEGNO in t else None
    return {"installato": SEGNO in t, "file": PERCORSO, "versione": versione, "di_tcv": SEGNO in t,
            "aggiornato": versione == __version__}


def controlla(root: Path, fail_on: str) -> None:
    if fail_on not in GRAVITA:
        raise ValueError(f"fail_on: {fail_on}")
    path = root / PERCORSO
    if path.is_file() and SEGNO not in path.read_text(encoding="utf-8", errors="replace"):
        raise FileExistsError(f"{PERCORSO} esiste e non e' di THE CODE VERIFIER: non lo tocco")


def scrivi(root: Path, contenuto: str) -> Path:
    path = root / PERCORSO
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contenuto, encoding="utf-8", newline="\n")
    return path
