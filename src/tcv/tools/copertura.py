"""File critici senza collaudi: funzioni Python complesse che nessun collaudo esegue (o nomina).

Dove la logica e' complicata si nascondono gli errori, e se nessun collaudo ci passa nessuno se ne accorge.
Si incrociano la complessita' delle funzioni (come lo strumento `complexity`) e la copertura:

- dai report di copertura gia' nel progetto (`coverage.xml` di coverage.py o pytest-cov, `lcov.info`,
  `coverage.json`): le funzioni complesse di cui i collaudi non eseguono nemmeno una riga. Un report piu'
  vecchio del file non vale per quel file (le righe sono cambiate);
- senza report: i file con funzioni complesse che nessun file di collaudo nomina (ne' il nome del modulo ne' un
  import).

Con `[tests] enabled = true` lo fa gia' lo strumento `tests`, con la copertura misurata in quel momento: questo
non parte. Risultati informativi, bassi solo per le funzioni molto complesse mai eseguite.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.tools.complexity import function_spans
from tcv.lingua import M_, N_, tr

MIN_COMPLESSITA = 10
# il punto d'ingresso di uno script legge le opzioni e chiama il resto: il rischio sta nelle funzioni che chiama
_INGRESSI = {"main", "_main", "main_async", "cli", "run_cli"}
# script di collaudo che le regole generali non riconoscono come tali (engine/collaudo_campo.py)
_SCRIPT_DI_COLLAUDO = ("collaudo_", "collaudi_")
MAX_REPORT = 50 * 1024 * 1024
REPORT = ("coverage.xml", "cobertura.xml", "cobertura-coverage.xml", "lcov.info", "coverage.json")

_CLASSE = re.compile(r"<class\b[^>]*\bfilename=\"([^\"]+)\"[^>]*>(.*?)</class>", re.DOTALL)
_RIGA_XML = re.compile(r"<line\b[^>]*\bnumber=\"(\d+)\"[^>]*\bhits=\"(\d+)\"")
_SORGENTE = re.compile(r"<source>([^<]+)</source>")


def leggi_cobertura(testo: str) -> dict[str, set[int]]:
    """coverage.xml (Cobertura): percorso come scritto nel report -> righe eseguite. Letto con le espressioni
    regolari, non con un parser XML: il file viene dal progetto."""
    out: dict[str, set[int]] = {}
    for m in _CLASSE.finditer(testo):
        righe = out.setdefault(m.group(1), set())
        righe |= {int(n) for n, hits in _RIGA_XML.findall(m.group(2)) if int(hits) > 0}
    return out


def sorgenti_cobertura(testo: str) -> list[str]:
    return [s.strip() for s in _SORGENTE.findall(testo)]


def leggi_lcov(testo: str) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {}
    attuale: set[int] | None = None
    for riga in testo.splitlines():
        riga = riga.strip()
        if riga.startswith("SF:"):
            attuale = out.setdefault(riga[3:], set())
        elif riga.startswith("DA:") and attuale is not None:
            parti = riga[3:].split(",")
            if len(parti) >= 2 and parti[0].isdigit() and parti[1].lstrip("-").isdigit() and int(parti[1]) > 0:
                attuale.add(int(parti[0]))
        elif riga == "end_of_record":
            attuale = None
    return out


def leggi_json(testo: str) -> dict[str, set[int]]:
    """coverage.json di coverage.py (`coverage json`)."""
    try:
        dati = json.loads(testo)
    except ValueError:
        return {}
    file = dati.get("files") if isinstance(dati, dict) else None
    if not isinstance(file, dict):
        return {}
    return {p: {int(n) for n in (info.get("executed_lines") or []) if isinstance(n, int)}
            for p, info in file.items() if isinstance(info, dict)}


def _funzioni_complesse(ctx: ProjectContext, rel: str, soglia: int) -> tuple[list, float] | None:
    """Le funzioni da `soglia` in su di un file Python del programma (dalla piu' complessa), con la data del file."""
    if (not rel.endswith((".py", ".pyw")) or ctx.is_test_path(rel)
            or PurePosixPath(rel).name.startswith(_SCRIPT_DI_COLLAUDO)):
        return None
    try:
        percorso = ctx.root / rel
        testo = percorso.read_text(encoding="utf-8", errors="replace")
        modificato = percorso.stat().st_mtime
    except OSError:
        return None
    complesse = sorted((f for f in function_spans(testo)
                        if f[3] >= soglia and f[0].rsplit(".", 1)[-1] not in _INGRESSI), key=lambda f: -f[3])
    return (complesse, modificato) if complesse else None


def _modulo(rel: str) -> str:
    p = PurePosixPath(rel)
    return p.parent.name if p.stem == "__init__" else p.stem


class Copertura(Tool):
    name = "copertura"
    description = N_("Interno: file Python con funzioni complesse che nessun collaudo esegue (dai report di copertura) o nomina")
    builtin = True
    cacheable = True

    _tests_acceso = False

    def execute(self, ctx, cfg, workdir, cache=None):
        self._tests_acceso = cfg.tests_enabled and not cfg.untrusted
        return super().execute(ctx, cfg, workdir, cache)

    def cache_options(self, cfg: Config) -> dict:
        return {"soglia": min(MIN_COMPLESSITA, cfg.complexity_threshold)}

    def applicable(self, ctx: ProjectContext):
        if not ctx.has_language("python"):
            return False, tr("nessun file Python")
        if self._tests_acceso:
            return False, tr("lo fa gia' lo strumento tests, con la copertura misurata ora ([tests] enabled = true)")
        if not any(ctx.is_test_path(f) and f.endswith(".py") for f in ctx.files):
            return False, tr("il progetto non ha collaudi Python: non c'e' niente da incrociare")
        return True, ""

    def _copertura(self, ctx: ProjectContext) -> tuple[dict[str, set[int]], dict[str, float], list[str]]:
        """(file del progetto -> righe eseguite, file -> data del report, report letti)."""
        righe: dict[str, set[int]] = {}
        quando: dict[str, float] = {}
        letti = []
        for rel in ctx.files:
            nome = PurePosixPath(rel).name
            if nome not in REPORT:
                continue
            percorso = ctx.root / rel
            try:
                if percorso.stat().st_size > MAX_REPORT:
                    continue
                testo = percorso.read_text(encoding="utf-8", errors="replace")
                data = percorso.stat().st_mtime
            except OSError:
                continue
            if nome.endswith(".xml"):
                trovati, basi = leggi_cobertura(testo), sorgenti_cobertura(testo)
            elif nome == "lcov.info":
                trovati, basi = leggi_lcov(testo), []
            else:
                trovati, basi = leggi_json(testo), []
            if not trovati:
                continue
            letti.append(rel)
            cartella = percorso.parent
            for scritto, eseguite in trovati.items():
                dove = self._nel_progetto(ctx, scritto, [cartella, *map(Path, basi), ctx.root])
                if dove:
                    righe.setdefault(dove, set()).update(eseguite)
                    quando[dove] = max(quando.get(dove, 0.0), data)
        return righe, quando, letti

    @staticmethod
    def _nel_progetto(ctx: ProjectContext, scritto: str, basi: list[Path]) -> str | None:
        p = Path(scritto)
        for candidato in ([p] if p.is_absolute() else [b / p for b in basi]):
            rel = ctx.rel(candidato)
            if rel and not rel.startswith(("/", "../")) and (ctx.root / rel).is_file():
                return rel
        return None

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        soglia = min(MIN_COMPLESSITA, cfg.complexity_threshold)
        coperte, quando, letti = self._copertura(ctx)
        collaudi: str | None = None
        out: list[Finding] = []
        vecchi = 0
        for rel in ctx.scan_files:
            trovate = _funzioni_complesse(ctx, rel, soglia)
            if not trovate:
                continue
            complesse, modificato = trovate
            if rel in coperte and modificato <= quando[rel] + 1:
                mai = [f for f in complesse if not any(f[1] < n <= f[2] for n in coperte[rel])]
                if mai:
                    out.append(self._risultato(rel, mai, M_("mai eseguite dai collaudi secondo il report di "
                                                            "copertura"), molto=mai[0][3] >= 2 * soglia))
                continue
            vecchi += rel in coperte
            if collaudi is None:
                collaudi = self._testo_dei_collaudi(ctx)
            modulo = _modulo(rel)
            # il trattino basso conta come separatore: test_tests_runner_end_to_end nomina tests_runner
            if not re.search(rf"(?<![a-z0-9]){re.escape(modulo.lower())}(?![a-z0-9])", collaudi):
                out.append(self._risultato(rel, complesse, M_("funzioni complesse in un file che nessun collaudo "
                                                              "nomina (modulo '{modulo}')", modulo=modulo),
                                           molto=False))
        dettaglio = [f"funzioni con complessita' da {soglia} in su"]
        if letti:
            dettaglio.append("copertura da " + ", ".join(letti))
            if vecchi:
                dettaglio.append(f"{vecchi} file cambiati dopo il report: guardati solo per nome")
        else:
            dettaglio.append("nessun report di copertura (coverage.xml, lcov.info, coverage.json): solo per nome")
        return out, "; ".join(dettaglio)

    @staticmethod
    def _testo_dei_collaudi(ctx: ProjectContext) -> str:
        """Nomi e contenuto dei file di collaudo Python, in minuscolo, in un testo solo."""
        parti = []
        for rel in ctx.files:
            if not (ctx.is_test_path(rel) and rel.endswith(".py")):
                continue
            parti.append(rel)
            try:
                parti.append((ctx.root / rel).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
        return "\n".join(parti).lower()

    @staticmethod
    def _risultato(rel: str, funzioni: list, perche: str, molto: bool) -> Finding:
        nome, riga, _fine, punti = funzioni[0]
        altre = ("" if len(funzioni) == 1 else M_(" e un'altra") if len(funzioni) == 2
                 else M_(" e altre {n}", n=len(funzioni) - 1))
        return Finding(
            tool="copertura", rule_id="funzioni-complesse-senza-collaudi", category=Category.QUALITY,
            severity=Severity.LOW if molto else Severity.INFO, path=rel, line=riga,
            message=M_("'{nome}' (complessita' {punti}){altre}: {perche}; un errore qui non lo trova nessun collaudo, "
                       "e' il primo posto dove scriverne uno", nome=nome, punti=punti, altre=altre, perche=perche))
