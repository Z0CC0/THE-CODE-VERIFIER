"""`tcv verifica`: tutto in un comando.

1. trova gli strumenti che servirebbero a questo progetto e mancano, e li installa
   se lo si chiede (scaricati da TCV quando possibile, altrimenti pip/winget/brew);
2. analizza il progetto, confrontando con il report precedente se c'e';
3. se lo si chiede, fa giudicare a Claude i risultati da rivedere e riscrive il report;
4. restituisce cio' che serve per il riassunto: punteggi, novita', i problemi da guardare.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from tcv import __version__
from tcv.context import build_context
from tcv.lingua import tr

from tcv.models import ToolState

REPORT_DIR = "tcv-report"
FORMATI = ["json", "html", "md", "review", "sbom"]

if TYPE_CHECKING:
    from tcv.engine import ScanResult


@dataclass
class Esito:
    result: "ScanResult | None" = None
    mancanti: list[str] = field(default_factory=list)      # utili e non installati
    installati: dict[str, str] = field(default_factory=dict)  # strumento -> esito dell'installazione
    revisione: str | None = None                           # testo del comando verdetti.automatici
    report: list[Path] = field(default_factory=list)


def utili_mancanti(root: Path, exclude: list[str] | None = None) -> list[str]:
    """Strumenti che si applicano a questo progetto e non sono installati."""
    from tcv.tools import all_tools

    ctx = build_context(root, exclude=exclude)
    out = []
    for tool in all_tools():
        state, _ = tool.availability()
        if state is ToolState.MISSING and tool.applicable(ctx)[0]:
            out.append(tool.name)
    return out


def installa(nomi: list[str], conferma: Callable[[str], bool], solo_scaricabili: bool = False) -> dict[str, str]:
    """Installa gli strumenti chiesti con `tcv setup`; con `solo_scaricabili` solo quelli che TCV scarica."""
    from tcv import setup

    steps = [s for s in setup.plan(nomi) if s.automatic and (not solo_scaricabili or s.manager == setup.DOWNLOAD)]
    scelti = [s for s in steps if conferma(tr("Installare {strumento} con {gestore} ({pacchetto})?", strumento=s.tool,
                                                   gestore=s.manager, pacchetto=s.package))]
    return setup.execute(scelti, assume_yes=True) if scelti else {}


def verifica(root: Path, *, installa_mancanti: bool = False, conferma: Callable[[str], bool] = lambda q: False,
             claude: bool = False, limite_claude: int = 30, untrusted: bool = False, progress=None,
             solo_scaricabili: bool = False, history: bool = True) -> Esito:
    from tcv.cli import write_outputs
    from tcv.config import load_config
    from tcv.engine import scan

    root = root.resolve()
    cfg = load_config(root, untrusted=untrusted)
    esito = Esito(mancanti=utili_mancanti(root, cfg.exclude))
    if installa_mancanti and esito.mancanti:
        esito.installati = installa(esito.mancanti, conferma, solo_scaricabili)
        esito.mancanti = utili_mancanti(root, cfg.exclude)
    out_dir = root / REPORT_DIR
    precedente = out_dir / "report.json"
    result = scan(root, progress=progress, baseline_path=precedente if precedente.is_file() else None,
                  untrusted=untrusted)
    if history:
        from tcv.history import append, entry_for
        append(result.root, entry_for(result, __version__))
    esito.result = result
    esito.report = write_outputs(result, out_dir, FORMATI)
    if claude:
        esito.revisione = _claude(root, result, limite_claude)
        esito.report = write_outputs(result, out_dir, FORMATI)
    return esito


def _claude(root: Path, result, limite: int) -> str:
    """verdetti.automatici sul report appena scritto, poi i verdetti entrano nel risultato."""
    from tcv.comandi import ErroreComando, carica, commit, esegui
    from tcv.review import apply_reviews, load_reviews
    from tcv.scoring import by_priority, compute

    ctx = carica(root)
    try:
        res = esegui(ctx, "verdetti.automatici", {"limite": limite})
    except ErroreComando as exc:
        return tr("revisione con Claude non fatta: {errore}", errore=str(exc).split(": ", 1)[-1])
    commit(ctx)
    result.reviews_applied += apply_reviews(result.findings, load_reviews(root))
    result.findings = by_priority(result.findings)
    result.scores = compute(result.findings)
    return res["text"]
