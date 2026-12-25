"""Progetti non fidati (`--untrusted`, pull request da fork): cio' che sta nel repository non decide cosa si vede.

Una pull request potrebbe aggiungere un commento `tcv: ignore` sopra il proprio problema, scriverne il verdetto
«falso positivo» in `.tcv-reviews.json` o cambiare `.tcv.toml` (esclusioni, soglia, soppressioni). Con
`--untrusted`:

- la configurazione viene dal ramo di destinazione (`--config-base RIF`, o il riferimento di `--changed`), o da
  un file indicato, o dalla base comune di TCV (vedi `config.fonte_fidata`); il `.tcv.toml` del progetto vale
  solo se non e' nel repository (scritto qui da chi usa TCV);
- un commento `tcv: ignore` vale solo se la sua riga non e' tra quelle aggiunte o cambiate rispetto al ramo di
  destinazione (un commento copiato sopra codice nuovo non vale, anche se lo stesso testo c'era gia' altrove);
- gli strumenti non leggono le proprie configurazioni e i propri file da ignorare scritti nel progetto
  (`.gitleaks.toml`, `.gitleaksignore`, `.trivyignore`, `trivy.yaml`, `osv-scanner.toml`, `.bandit`,
  `.semgrepignore`, `.hadolint.yaml`, `zizmor.yml`, `.shellcheckrc`, `[tool.vulture]`, `.golangci.yml`) ne' i
  commenti che spengono un avviso (`gitleaks:allow`, `# hadolint ignore=`, `# zizmor: ignore[...]`,
  `flawfinder: ignore`, `cppcheck-suppress`, `nosec`, `noqa`, `nosemgrep`): usano quelle di TCV;
- i verdetti valgono se vengono dal ramo di destinazione o da un `.tcv-reviews.json` fuori dal repository;
- `--require strumento,...` fa fallire la verifica se uno strumento richiesto non gira.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from tcv.config import testo_in_git, tracciato
from tcv.lingua import tr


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


def file_di_tcv(workdir: Path, nome: str, testo: str = "") -> Path:
    """Un file di configurazione scritto da TCV nella cartella di lavoro di uno strumento: con --untrusted lo
    strumento legge questo e non quello del progetto (una pull request non puo' spegnere regole o ignorare
    avvisi con .gitleaks.toml, .trivyignore, osv-scanner.toml, .bandit, .hadolint.yaml...)."""
    percorso = workdir / nome
    percorso.write_text(testo, encoding="utf-8")
    return percorso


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
            return {}, tr("nessun verdetto nel riferimento {rif}", rif=rif)
        try:
            data = json.loads(testo)
        except ValueError:
            return {}, tr("{file} del riferimento {rif} non si legge", file=NOME_VERDETTI, rif=rif)
        return ({r["fingerprint"]: r for r in data.get("reviews", []) if isinstance(r, dict) and r.get("fingerprint")}
                if isinstance(data, dict) else {}), tr("i verdetti del riferimento {rif}", rif=rif)
    if (root / NOME_VERDETTI).is_file() and tracciato(root, NOME_VERDETTI) is False:
        try:
            return load_reviews(root), tr("{file} scritto qui (non e' nel repository)", file=NOME_VERDETTI)
        except ValueError:
            return {}, tr("{file} non si legge", file=NOME_VERDETTI)
    if (root / NOME_VERDETTI).is_file():
        return {}, tr("{file} del progetto non usato (e' nel repository)", file=NOME_VERDETTI)
    return {}, ""


def requisiti_mancanti(runs, richiesti: list[str]) -> list[str]:
    """Gli strumenti richiesti che non hanno girato davvero (mancanti, falliti, saltati o non lanciati)."""
    stato = {r.name: r for r in runs}
    out = []
    for nome in richiesti:
        r = stato.get(nome)
        if r is None:
            out.append(tr("{nome}: non lanciato", nome=nome))
        elif r.state.value != "ok":
            out.append(f"{nome}: {r.state.value}" + (f" ({r.detail[:120]})" if r.detail else ""))
    return out
