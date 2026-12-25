"""Scan orchestration."""

from __future__ import annotations

import os
import platform
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from tcv import __version__, eta
from tcv.baseline import BaselineDiff, compare, load_report
from tcv.config import Config, load_config
from tcv.context import ProjectContext, build_context, git_changed
from tcv.dedup import deduplicate
from tcv.enrich import (SourceCache, apply_inline_suppressions, applica_severita, assign_fingerprints,
                        attach_snippets, ripulisci)
from tcv.filters import triage
from tcv.lingua import tr
from tcv.models import NUOVI, SECURITY_CATEGORIES, Finding, Severity, Status, ToolRun, ToolState
from tcv.review import apply_reviews, load_reviews
from tcv.scoring import Scores, by_priority, compute, priority
from tcv.tools import Tool, all_tools

REPORT_SCHEMA = 1


@dataclass
class ScanResult:
    root: Path
    started: str
    context: ProjectContext
    config: Config
    runs: list[ToolRun]
    findings: list[Finding]
    scores: Scores
    baseline: BaselineDiff | None = None
    reviews_applied: int = 0
    source: object = None  # SourceCache, used by the review document
    platform: str = field(default_factory=lambda: f"{platform.system()} {platform.machine()}")
    warnings: list[str] = field(default_factory=list)
    cache_hits: int = 0
    saved: dict | None = None  # the report this result was read from (`tcv report`)
    changed: dict | None = None  # --changed / --staged: {"base", "files"}
    senza_percorsi: bool = False  # report da condividere: niente percorsi assoluti (cartella, configurazione)
    impronte: dict = field(default_factory=dict)  # eta' delle impronte (tcv.eta), per la volta dopo
    sla: dict | None = None                       # riassunto delle scadenze per gravita'
    in_scadenza: list = field(default_factory=list)  # soppressioni, commenti e verdetti che scadono a breve

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if f.status is Status.ACTIVE]

    @property
    def suppressed(self) -> list[Finding]:
        return [f for f in self.findings if f.status is Status.SUPPRESSED]

    def coverage_gaps(self) -> list[str]:
        if self.saved is not None:
            return list(self.saved.get("coverage_gaps", []))
        gaps = []
        for r in self.runs:
            if r.state is ToolState.FAILED:
                gaps.append(tr("{nome}: fallito ({dettaglio})", nome=r.name, dettaglio=r.detail))
            elif r.state is ToolState.MISSING:
                gaps.append(tr("{nome}: non installato", nome=r.name))
        return gaps

    def failed_tools(self) -> list[ToolRun]:
        return [r for r in self.runs if r.state is ToolState.FAILED]

    def to_dict(self) -> dict:
        findings = [f.to_dict() for f in sorted(
            self.findings, key=lambda f: (f.status.value, -priority(f), f.path or "", f.line or 0))]
        if self.saved is not None:
            return self._condivisibile({**self.saved, "findings": findings})
        return self._condivisibile(self._dati(findings))

    def _condivisibile(self, d: dict) -> dict:
        """Con senza_percorsi i percorsi assoluti (la cartella del progetto, il file di configurazione, il report di
        confronto) diventano nomi: il report si puo' dare ad altri senza dire come sono fatte le cartelle."""
        if not self.senza_percorsi:
            return d
        d = {**d, "root": Path(str(d.get("root") or self.root)).name}
        if isinstance(d.get("project"), dict) and d["project"].get("config"):
            d["project"] = {**d["project"], "config": Path(str(d["project"]["config"])).name}
        if isinstance(d.get("baseline"), dict) and d["baseline"].get("source"):
            d["baseline"] = {**d["baseline"], "source": Path(str(d["baseline"]["source"])).name}
        cartella = str(self.root)
        d["warnings"] = [str(w).replace(cartella, d["root"]) for w in d.get("warnings") or []]
        d["coverage_gaps"] = [str(w).replace(cartella, d["root"]) for w in d.get("coverage_gaps") or []]
        return d

    def _dati(self, findings: list[dict]) -> dict:
        ctx = self.context
        return {
            "schema": REPORT_SCHEMA,
            "tool": "THE CODE VERIFIER",
            "version": __version__,
            "started": self.started,
            "platform": self.platform,
            "root": str(self.root),
            "project": {
                "files": len(ctx.files),
                "languages": ctx.languages,
                "stack": ctx.stack(),
                "python_imports_detected": sorted(ctx.python_imports)[:200],
                "git_repo": ctx.is_git_repo,
                "config": str(ctx.root / ".tcv.toml") if self.config.source else None,
                "config_basi": list(self.config.basi),
                "untrusted": self.config.untrusted,
            },
            "scores": self.scores.to_dict(),
            "baseline": self.baseline.to_dict() if self.baseline else None,
            "changed": self.changed,
            "coverage_gaps": self.coverage_gaps(),
            "warnings": self.warnings,
            "tools": [r.to_dict() for r in self.runs],
            "summary": {
                "active": len(self.active),
                "suppressed": len(self.suppressed),
                "reviews_applied": self.reviews_applied,
                "pending_review": sum(1 for f in self.active if not f.review),
                "cache_hits": self.cache_hits,
            },
            "findings": findings,
            "sla": self.sla,
            "in_scadenza": self.in_scadenza,
            "impronte": eta.da_salvare(self.impronte, self.findings),
            "limits": [
                tr("L'analisi statica non trova errori di logica (es. ordini rifiutati, "
                   "calcoli sbagliati): servono test che eseguono il programma."),
                tr("Il punteggio e' indicativo e dipende dagli strumenti effettivamente eseguiti."),
            ],
        }

    @classmethod
    def from_report(cls, data: dict, root: Path | None = None) -> "ScanResult":
        """Rebuild a result from report.json, to write it again in other formats. `root`: la cartella del
        progetto, se si sa (un report scritto con senza_percorsi ha solo il nome)."""
        if "findings" not in data or "scores" not in data:
            raise ValueError(tr("non e' un report di THE CODE VERIFIER"))
        if int(data.get("schema", 1)) > REPORT_SCHEMA:
            raise ValueError(tr("report scritto da una versione piu' nuova di THE CODE VERIFIER"))
        root = root or Path(data.get("root") or ".")
        proj = data.get("project") or {}
        ctx = ProjectContext(root=root, languages=dict(proj.get("languages") or {}),
                             is_git_repo=bool(proj.get("git_repo")))
        s = data["scores"]
        scores = Scores(int(s["security"]), int(s["quality"]), float(s.get("security_weight", 0)),
                        float(s.get("quality_weight", 0)), int(s.get("in_collaudi", 0)))
        runs = [ToolRun(r["name"], ToolState(r["state"]), r.get("detail", ""), [], float(r.get("duration_s", 0)),
                        r.get("version"), count=int(r.get("findings", 0))) for r in data.get("tools", [])]
        b = data.get("baseline")
        diff = BaselineDiff(b["source"], b.get("new", 0), b.get("existing", 0),
                            list(b.get("resolved_findings", [])), int(b.get("returned") or 0)) if b else None
        summary = data.get("summary") or {}
        return cls(root, data.get("started", ""), ctx, Config(), runs,
                   [Finding.from_dict(f) for f in data["findings"]], scores, diff,
                   reviews_applied=int(summary.get("reviews_applied", 0)), source=SourceCache(ctx),
                   platform=data.get("platform", ""), warnings=list(data.get("warnings", [])), saved=data,
                   changed=data.get("changed"), impronte=dict(data.get("impronte") or {}), sla=data.get("sla"),
                   in_scadenza=list(data.get("in_scadenza") or []))


def select_tools(only: list[str] | None, skip: list[str] | None) -> list[Tool]:
    tools = all_tools()
    names = {t.name for t in tools}
    for n in (only or []) + (skip or []):
        if n not in names:
            raise ValueError(tr("strumento sconosciuto: {nome} (disponibili: {nomi})", nome=n, nomi=", ".join(sorted(names))))
    if only:
        tools = [t for t in tools if t.name in only]
    if skip:
        tools = [t for t in tools if t.name not in skip]
    return tools


def default_jobs() -> int:
    return max(1, min(4, (os.cpu_count() or 2)))


def fuori_analisi(path: str | None, exclude: list[str]) -> bool:
    """Un risultato dentro una cartella esclusa (node_modules, build, release, [scan].exclude...): alcuni strumenti
    (gitleaks, trivy su una cartella) guardano tutti i file e non sanno delle esclusioni di TCV."""
    if not path:
        return False
    from tcv.context import DEFAULT_EXCLUDED_DIRS, _excluded
    parti = path.replace("\\", "/").split("/")
    return any(p in DEFAULT_EXCLUDED_DIRS for p in parti[:-1]) or _excluded(path.replace("\\", "/"), exclude)


def scan(root: Path, only: list[str] | None = None, skip: list[str] | None = None,
         progress=None, jobs: int | None = None, baseline_path: Path | None = None,
         untrusted: bool = False, cache: bool | None = None, timeout: int | None = None,
         cfg: Config | None = None, changed: str | None = None, staged: bool = False,
         files: list[str] | None = None, verifica_segreti: bool = False,
         immagini: list[str] | None = None, config_base: str | None = None) -> ScanResult:
    """Run the tools and post-process the findings.

    Settings: defaults < .tcv.toml < TCV_* variables < the arguments given here.
    With `changed` (a Git reference, "HEAD" for uncommitted work) or `staged`
    only findings in the changed files are kept, and tools that the changed
    files cannot concern are skipped.

    With `untrusted`, settings, `tcv: ignore` comments and verdicts come from `config_base` (a file or a git
    reference: the target branch of a pull request), or from the reference of `changed`: see tcv.non_fidati.
    """
    root = root.resolve()
    if not root.is_dir():
        raise ValueError(tr("cartella non trovata: {cartella}", cartella=root))
    rif_fidato = _rif_fidato(untrusted, config_base, changed)
    cfg = _prepara_config(root, cfg, untrusted, rif_fidato, cache, timeout)
    richieste = _richieste(cfg, verifica_segreti, immagini, only)
    baseline_data = load_report(baseline_path) if baseline_path else None
    ctx = build_context(root, exclude=cfg.exclude)
    baseline_data = _limita_ai_cambiati(ctx, root, changed, staged, files, baseline_data)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tools = select_tools(only, skip)
    warnings = _avvisi_config(cfg, richieste)
    result_cache = _apri_cache(ctx, cfg, warnings)
    runs = _esegui_strumenti(tools, ctx, cfg, result_cache, progress, jobs)

    src = SourceCache(ctx)
    findings = [f for r in runs for f in r.findings if not fuori_analisi(f.path, cfg.exclude)]
    findings = triage(findings, ctx, cfg)
    from tcv import scadenze
    in_scadenza: list[dict] = scadenze.soppressioni_vicine(cfg)
    rif_commenti = _commenti_ignore(findings, src, root, cfg, rif_fidato, in_scadenza, warnings)
    findings = _rifinisci(findings, ctx, cfg, src, warnings)
    verdetti = _verdetti(root, cfg, rif_commenti, warnings)
    in_scadenza += scadenze.verdetti_vicini(verdetti)
    applied = apply_reviews(findings, verdetti, root)
    from tcv.precisione import applica_condivisi, calcola_fiducia
    applica_condivisi(findings, src, root.resolve().name)
    calcola_fiducia(findings)
    _spiega_percorsi(findings)
    diff, impronte, oggi = _eta_e_confronto(findings, root, runs, ctx, started, baseline_data, baseline_path)
    giorni_sla = cfg.sla_giorni if cfg.sla_attivo else None
    eta.assegna_sla(findings, giorni_sla)
    info = {"base": ctx.changed_base, "files": len(ctx.scan_files)} if ctx.changed is not None else None
    return ScanResult(root, started, ctx, cfg, runs, by_priority(findings), compute(findings), diff,
                      reviews_applied=applied, source=src, warnings=warnings,
                      cache_hits=result_cache.hits if result_cache else 0, changed=info, impronte=impronte,
                      sla=eta.riassunto_sla(findings, giorni_sla, oggi, cfg.sla_avvisa),
                      in_scadenza=scadenze.ordina(in_scadenza))


_VERO = ("1", "true", "yes", "on", "si")


def _rif_fidato(untrusted: bool, config_base: str | None, changed: str | None) -> str | None:
    """Da dove vengono impostazioni, commenti e verdetti di un progetto non fidato (None: progetto fidato, o nessun
    riferimento)."""
    if untrusted or os.environ.get("TCV_UNTRUSTED", "").strip().lower() in _VERO:
        return config_base or (changed if changed and changed != "HEAD" else None)
    return None


def _prepara_config(root: Path, cfg: Config | None, untrusted: bool, rif_fidato: str | None,
                    cache: bool | None, timeout: int | None) -> Config:
    """La configurazione della scansione: .tcv.toml (o quella data), poi le restrizioni e gli argomenti."""
    cfg = cfg or load_config(root, untrusted=untrusted, base=rif_fidato)
    if untrusted and not cfg.untrusted:
        from tcv.config import restrict_untrusted
        cfg.untrusted = True
        restrict_untrusted(cfg)
    from tcv.runner import imposta_passa
    imposta_passa(cfg.ambiente_passa)  # le variabili segrete che la persona fa arrivare agli strumenti
    if cache is not None:
        cfg.cache_enabled = cache
    if timeout is not None:
        cfg.timeout = timeout
    return cfg


def _richieste(cfg: Config, verifica_segreti: bool, immagini: list[str] | None, only: list[str] | None) -> list[str]:
    """Le richieste della riga di comando (segreti verificati, immagini, strumenti per nome); gli avvisi su quelle
    non fatte."""
    richieste = []
    if verifica_segreti:  # trufflehog manda i segreti ai servizi: mai per un progetto non fidato
        if cfg.untrusted:
            richieste.append(tr("verifica dei segreti non fatta: il progetto non e' fidato (--untrusted)"))
        else:
            cfg.trufflehog_enabled = True
    if immagini:
        from tcv.config import _immagini
        cfg.trivy_immagini = _immagini(immagini, "--immagini")
    cfg.richiesti = set(only or [])  # chiesti per nome: partono anche quelli spenti di default (pyright, mutazioni)
    return richieste


def _limita_ai_cambiati(ctx: ProjectContext, root: Path, changed: str | None, staged: bool,
                        files: list[str] | None, baseline_data: dict | None) -> dict | None:
    """Con --changed, --staged o un elenco di file: solo quei file (e il confronto ristretto a loro)."""
    if not (changed or staged or files is not None):
        return baseline_data
    if files is not None:  # un elenco dato (es. i file di una pull request, nella copia della base)
        ctx.limit_to({f.strip().replace("\\", "/").removeprefix("./") for f in files if f.strip()}, "elenco")
    else:
        ctx.limit_to(git_changed(root, changed, staged), "stage" if staged else (changed or ""))
    if baseline_data:
        baseline_data = {**baseline_data, "findings": [
            f for f in baseline_data.get("findings", []) if f.get("path") in (ctx.changed or set())]}
    return baseline_data


def _avvisi_config(cfg: Config, richieste: list[str]) -> list[str]:
    warnings = list(cfg.warnings) + richieste
    known = {t.name for t in all_tools()}
    for name in cfg.disable:
        if name not in known:
            warnings.append(tr("[scan].disable: strumento sconosciuto {nome!r}", nome=name))
    return warnings


def _apri_cache(ctx: ProjectContext, cfg: Config, warnings: list[str]):
    if not cfg.cache_enabled:
        return None
    from tcv.cache import ResultCache
    try:
        return ResultCache.open(ctx, cfg)
    except (OSError, ValueError) as exc:
        warnings.append(tr("cache non usata: {errore}", errore=exc))
        return None


def _esegui_strumenti(tools: list[Tool], ctx: ProjectContext, cfg: Config, result_cache, progress,
                      jobs: int | None) -> list[ToolRun]:
    """Gli strumenti in parallelo, ognuno con la sua cartella temporanea; i risultati nell'ordine degli strumenti."""
    with tempfile.TemporaryDirectory(prefix="tcv-") as tmp:
        def job(tool: Tool) -> ToolRun:
            workdir = Path(tmp) / tool.name
            workdir.mkdir(exist_ok=True)
            run_ = tool.execute(ctx, cfg, workdir, cache=result_cache)
            if progress:
                progress(tool.name, run_)
            return run_

        with ThreadPoolExecutor(max_workers=jobs or cfg.jobs or default_jobs()) as pool:
            return list(pool.map(job, tools))


def _commenti_ignore(findings: list[Finding], src: SourceCache, root: Path, cfg: Config, rif_fidato: str | None,
                     in_scadenza: list[dict], warnings: list[str]) -> str | None:
    """I commenti `tcv: ignore`; con un progetto non fidato valgono solo quelli gia' presenti nel ramo di
    destinazione. Restituisce quel riferimento (None: nessuno, o un file di configurazione)."""
    from tcv import non_fidati
    rif_commenti = rif_fidato if rif_fidato and not Path(rif_fidato).is_file() else None
    fidato = non_fidati.commenti_fidati(root, rif_commenti) if cfg.untrusted else None
    ignorati = apply_inline_suppressions(findings, src, root, fidato, in_scadenza)
    if ignorati:
        if rif_commenti:
            warnings.append(tr("progetto non fidato: {n} commenti tcv: ignore non considerati (non presenti nel "
                               "ramo di destinazione)", n=ignorati))
        else:
            warnings.append(tr("progetto non fidato: {n} commenti tcv: ignore non considerati (non presenti nel "
                               "ramo di destinazione: nessun riferimento indicato, --config-base RIF)", n=ignorati))
    return rif_commenti


def _rifinisci(findings: list[Finding], ctx: ProjectContext, cfg: Config, src: SourceCache,
               warnings: list[str]) -> list[Finding]:
    """Doppioni, file cambiati, EPSS e KEV, gravita' di [severita], righe di codice, impronte."""
    findings = deduplicate(findings)
    if ctx.changed is not None:
        findings = [f for f in findings if touches_changed(f, ctx.changed)]
    if cfg.deps_online and not cfg.untrusted:  # EPSS e KEV: solo id di CVE pubbliche, mai per un progetto non fidato
        from tcv import minacce
        warnings += minacce.applica(findings)
    applica_severita(findings, cfg.severita)
    attach_snippets(findings, src)
    assign_fingerprints(findings, src)
    ripulisci(findings)
    return findings


def _verdetti(root: Path, cfg: Config, rif_commenti: str | None, warnings: list[str]):
    if not cfg.untrusted:
        return load_reviews(root)
    from tcv import non_fidati
    verdetti, da_dove = non_fidati.verdetti_fidati(root, rif_commenti)
    if da_dove:
        warnings.append(tr("progetto non fidato: verdetti da {fonte}", fonte=da_dove))
    return verdetti


def _spiega_percorsi(findings: list[Finding]) -> None:
    from tcv.lingua import Testo, inglese, percorso_di
    from tcv.percorsi import spiega_risultato
    for f in findings:  # il percorso dei dati in una frase, prima delle altre note (in italiano e in inglese)
        if not f.trace:
            continue
        dati = {"trace": f.trace, "rule_id": f.rule_id, "cwe": f.cwe}
        it = spiega_risultato(dati, en=False)
        if not it:
            continue
        frase = Testo(it, spiega_risultato({**dati, "trace": percorso_di(f, "en")}, en=True))
        if (frase.en if inglese() else it) not in f.notes:
            f.nota(frase, inizio=True)


def _eta_e_confronto(findings: list[Finding], root: Path, runs: list[ToolRun], ctx: ProjectContext, started: str,
                     baseline_data: dict | None, baseline_path: Path | None):
    """Il confronto con il report dato e le date di prima comparsa: (confronto, impronte, giorno)."""
    diff = compare(findings, baseline_data, str(baseline_path)) if baseline_data else None
    oggi = eta.giorno(started)
    precedente = baseline_data if baseline_data is not None else report_precedente(root)
    impronte, tornati = eta.aggiorna(findings, precedente, oggi, {r.name for r in runs if r.state is ToolState.OK},
                                     ctx.changed, confronto=baseline_data is not None)
    if diff is not None and tornati:
        diff.new -= tornati
        diff.returned = tornati
    return diff, impronte, oggi


def report_precedente(root: Path) -> dict | None:
    """Il report dell'ultima scansione nel progetto, per le date di prima comparsa (anche senza confronto)."""
    path = root / "tcv-report" / "report.json"
    if not path.is_file():
        return None
    try:
        return load_report(path)
    except ValueError:
        return None


def touches_changed(f: Finding, changed: set[str]) -> bool:
    """A finding counts if it is in a changed file, or if its data path passes
    through one (the bug is in unchanged code, but the change made it reachable)."""
    if f.path is None:
        return True
    return f.path in changed or any(step and step[0] in changed for step in f.trace)


def gate_failures(result: ScanResult, fail_on: str | None, only_new: bool) -> list[Finding]:
    """Active security findings at or above `fail_on` (only new ones if requested)."""
    if not fail_on or fail_on == "none":
        return []
    threshold = Severity(fail_on)
    hits = [f for f in result.active
            if f.category in SECURITY_CATEGORIES and f.severity.rank >= threshold.rank]
    if only_new and result.baseline is not None:
        hits = [f for f in hits if f.baseline in NUOVI]
    return hits
