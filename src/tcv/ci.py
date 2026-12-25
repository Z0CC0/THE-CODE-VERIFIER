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

import re
from pathlib import Path

from tcv import __version__
from tcv.lingua import tr


REPO = "Z0CC0/THE-CODE-VERIFIER"
CHECKOUT = "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5"
PERCORSO = ".github/workflows/tcv.yml"
SEGNO = "# Scritto da THE CODE VERIFIER (tcv ci installa)"
GRAVITA = ("", "critical", "high", "medium", "low")
ZERI = "0" * 40


def riferimento(sha: str | None) -> str:
    """`Z0CC0/THE-CODE-VERIFIER@<sha> # v<versione>`, o il tag se lo SHA non si e' potuto chiedere."""
    return f"{REPO}@{sha} # v{__version__}" if sha else f"{REPO}@v{__version__}"


RIUTILIZZABILE = ".github/workflows/tcv-riutilizzabile.yml"


def runs_on(runner: str) -> str:
    """`github` -> ubuntu-latest (minuti di GitHub); altrimenti le etichette del runner, es. `self-hosted,windows`."""
    if not runner or runner == "github":
        return "ubuntu-latest"
    etichette = [e.strip() for e in runner.split(",") if e.strip()]
    if not all(re.fullmatch(r"[A-Za-z0-9_.-]+", e) for e in etichette):
        raise ValueError(tr("etichette del runner non valide: {runner}", runner=runner))
    return etichette[0] if len(etichette) == 1 else "[" + ", ".join(etichette) + "]"


def testo_riutilizzabile(sha: str | None, fail_on: str = "", runner: str = "github") -> str:
    """Il tcv.yml corto che chiama il workflow riutilizzabile di TCV."""
    ref = f"{REPO}/{RIUTILIZZABILE}@{sha} # v{__version__}" if sha else f"{REPO}/{RIUTILIZZABILE}@v{__version__}"
    con = []
    if fail_on:
        con.append(f"      fail-on: {fail_on}")
    if runner and runner != "github":
        etichette = runs_on(runner).strip("[]").split(", ")
        valore = '"' + etichette[0] + '"' if len(etichette) == 1 else "[" + ", ".join(f'"{e}"' for e in etichette) + "]"
        con.append(f"      runner: '{valore}'")
    blocco_con = ("\n    with:\n" + "\n".join(con)) if con else ""
    return f"""{SEGNO} {__version__} (riutilizzabile).
# Per aggiornarlo: tcv ci installa . --riutilizzabile (sostituisce questo file). I passi stanno nel workflow di TCV.
name: THE CODE VERIFIER

on:
  push:
  pull_request:
  schedule:
    - cron: "17 6 * * 1"   # ogni lunedi': tutto il progetto, anche le vulnerabilita' nuove
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: tcv-${{{{ github.ref }}}}
  cancel-in-progress: true

jobs:
  tcv:
    uses: {ref}
    permissions:
      contents: read
      pull-requests: write     # il commento con il riepilogo
      security-events: write   # la scheda Security, dove c'e'{blocco_con}
"""


def testo(sha: str | None, fail_on: str = "", runner: str = "github") -> str:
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
    runs-on: {runs_on(runner)}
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
        raise FileExistsError(tr("{percorso} esiste e non e' di THE CODE VERIFIER: non lo tocco", percorso=PERCORSO))


def scrivi(root: Path, contenuto: str) -> Path:
    path = root / PERCORSO
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(contenuto, encoding="utf-8", newline="\n")
    return path


# ------------------------------------------------------------------ Dependabot
DEPENDABOT = ".github/dependabot.yml"
SEGNO_DEPENDABOT = "# Scritto da THE CODE VERIFIER (tcv ci dependabot)"
_ECOSISTEMI = [  # (file che lo rivela, ecosistema di Dependabot)
    (("package.json",), "npm"), (("requirements.txt", "pyproject.toml", "setup.py", "Pipfile"), "pip"),
    (("Cargo.toml",), "cargo"), (("go.mod",), "gomod"), (("composer.json",), "composer"), (("Gemfile",), "bundler"),
    (("Dockerfile",), "docker"), (("pom.xml",), "maven"), (("build.gradle", "build.gradle.kts"), "gradle"),
]


def ecosistemi(files: list[str]) -> list[tuple[str, str]]:
    """(ecosistema, cartella) per ogni manifest del progetto, senza node_modules e simili."""
    from pathlib import PurePosixPath
    out: set[tuple[str, str]] = set()
    for f in files:
        p = PurePosixPath(f)
        for nomi, eco in _ECOSISTEMI:
            if p.name in nomi or (eco == "pip" and p.name.startswith("requirements") and p.name.endswith(".txt")) \
                    or (eco == "docker" and p.name.startswith("Dockerfile")):
                out.add((eco, "/" if str(p.parent) == "." else "/" + str(p.parent)))
        if p.suffix == ".csproj":
            out.add(("nuget", "/" if str(p.parent) == "." else "/" + str(p.parent)))
    if any(f.startswith(".github/workflows/") for f in files):
        out.add(("github-actions", "/"))
    return sorted(out)


def testo_dependabot(voci: list[tuple[str, str]]) -> str:
    blocchi = []
    for eco, cartella in voci:
        blocchi.append(f"""  - package-ecosystem: "{eco}"
    directory: "{cartella}"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    cooldown:
      default-days: 7
    groups:
      aggiornamenti-minori:
        update-types: ["minor", "patch"]""")
    return (f"{SEGNO_DEPENDABOT} {__version__}.\n"
            "# Ogni settimana Dependabot apre pull request con le versioni nuove (minori e correzioni insieme);\n"
            "# propone una versione solo dopo 7 giorni dall'uscita (cooldown: i pacchetti compromessi di solito\n"
            "# vengono scoperti prima). Gli avvisi di sicurezza arrivano subito, anche fuori settimana, se in\n"
            "# GitHub sono attivi.\n"
            "version: 2\nupdates:\n" + "\n".join(blocchi) + "\n")
