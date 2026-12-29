"""Scan orchestration."""

from __future__ import annotations

import copy
import os
import platform
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from tcv import __version__, eta, letture
from tcv.baseline import BaselineDiff, compare, load_report
from tcv.config import Config, load_config
from tcv.context import ProjectContext, build_context, git_changed
from tcv.dedup import deduplicate
from tcv.enrich import (SourceCache, apply_inline_suppressions, applica_severita, assign_fingerprints,
                        attach_snippets, ripulisci)
from tcv.filters import triage
from tcv.lingua import LINGUE, M_, N_, Testo, due_lingue, lingua, tr, tr_in, tr_n, traduci, unisci
from tcv.models import NUOVI, SECURITY_CATEGORIES, SEMPLIFICA, Category, Finding, Severity, Status, ToolRun, ToolState
from tcv.review import apply_reviews, load_reviews
from tcv.scoring import Scores, by_priority, compute, formula, priority
from tcv.tools import Tool, all_tools
from tcv.voto import campi, valuta

REPORT_SCHEMA = 1


def righe_in_meno(f: Finding) -> int:
    """Le righe che toglie una riscrittura piu' corta (0 per gli altri risultati)."""
    return int((f.rewrite or {}).get("saved") or 0)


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
    # Cio' che non e' stato controllato oltre agli strumenti falliti o mancanti (file non letti, strumenti chiesti e
    # non eseguiti...): testi M_ nelle due lingue, vedi _chiesti_e_non_eseguiti e lacune_dei_file
    lacune: list = field(default_factory=list)

    @property
    def active(self) -> list[Finding]:
        """I problemi attivi; il codice che si puo' accorciare non e' un problema e sta in `semplificazioni`."""
        return [f for f in self.findings if f.status is Status.ACTIVE and not f.da_semplificare]

    @property
    def semplificazioni(self) -> list[Finding]:
        """Il codice che si puo' riscrivere piu' corto, dal risparmio piu' grande."""
        punti = [f for f in self.findings if f.status is Status.ACTIVE and f.da_semplificare]
        return sorted(punti, key=lambda f: (-righe_in_meno(f), f.path or "", f.line or 0))

    @property
    def suppressed(self) -> list[Finding]:
        return [f for f in self.findings if f.status is Status.SUPPRESSED]

    def coverage_gaps(self) -> list[str]:
        """Cio' che la scansione non ha controllato, nella lingua in uso (anche per un report riletto)."""
        if self.saved is not None:
            return _avvisi_salvati(self.saved, "coverage_gaps")
        return [nella_lingua(g) for g in self._lacune()]

    def _lacune(self) -> list:
        gaps: list = []
        for r in self.runs:
            if r.state is ToolState.FAILED:
                gaps.append(M_("{nome}: fallito ({dettaglio})", nome=r.name, dettaglio=due_lingue(r.detail)))
            elif r.state is ToolState.MISSING:
                gaps.append(M_("{nome}: non installato", nome=r.name))
        return gaps + list(self.lacune)

    def failed_tools(self) -> list[ToolRun]:
        return [r for r in self.runs if r.state is ToolState.FAILED]

    def to_dict(self) -> dict:
        findings = [f.to_dict() for f in sorted(
            self.findings, key=lambda f: (f.status.value, -priority(f), -f.severity.rank, f.path or "", f.line or 0))]
        if self.saved is not None:  # i testi di TCV nella lingua in uso: dalle due lingue salvate, o dal catalogo
            s = self.saved
            return self._condivisibile({**s, "findings": findings, "coverage_gaps": self.coverage_gaps(),
                                        "warnings": [nella_lingua(w) for w in self.warnings],
                                        "limits": _salvati(s, "limits", s.get("limits") or []),
                                        "scores": {**(s.get("scores") or {}),
                                                   "formula": _salvati(s, "formula",
                                                                       (s.get("scores") or {}).get("formula"))},
                                        "tools": [{**t, "detail": _dettaglio_salvato(s, t)}
                                                  for t in s.get("tools") or []]})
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
        if isinstance(d.get("by_language"), dict):
            def senza(v):
                if isinstance(v, dict):
                    return {k: senza(x) for k, x in v.items()}
                if isinstance(v, list):
                    return [senza(x) for x in v]
                return str(v).replace(cartella, d["root"])
            d["by_language"] = {codice: senza(voci) for codice, voci in d["by_language"].items()
                                if isinstance(voci, dict)}
        return d

    def _dati(self, findings: list[dict]) -> dict:
        ctx = self.context
        lacune, avvisi = self._lacune(), list(self.warnings)
        # le stesse nelle due lingue, per rileggere il report nell'altra (coverage_gaps e warnings sono nella lingua
        # della scansione); solo se servono: le frasi fisse senza M_ si traducono anche rileggendo (nella_lingua)
        # i testi di TCV nelle due lingue, per rileggere il report nell'altra: lacune e avvisi, limiti, la formula
        # del punteggio e i dettagli degli strumenti (questi scritti nella lingua della scansione, dal catalogo)
        dettagli = {r.name: due_lingue(r.detail) for r in self.runs if r.detail}
        per_lingua = {"by_language": {codice: {"coverage_gaps": [nella_lingua(g, codice) for g in lacune],
                                               "warnings": [nella_lingua(w, codice) for w in avvisi],
                                               "limits": [tr_in(codice, x) for x in LIMITI],
                                               "formula": formula(codice),
                                               "tools": {n: nella_lingua(d, codice) for n, d in dettagli.items()}}
                                      for codice in LINGUE}}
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
            "coverage_gaps": [nella_lingua(g) for g in lacune],
            "warnings": [nella_lingua(w) for w in avvisi],
            **per_lingua,
            "tools": [r.to_dict() for r in self.runs],
            "summary": {
                "active": len(self.active),
                "suppressed": len(self.suppressed),
                "reviews_applied": self.reviews_applied,
                "pending_review": sum(1 for f in self.active if not f.review),
                "cache_hits": self.cache_hits,
                "simplify": {"count": len(self.semplificazioni),
                             "lines": sum(righe_in_meno(f) for f in self.semplificazioni)},
            },
            "findings": findings,
            "sla": self.sla,
            "in_scadenza": self.in_scadenza,
            "impronte": eta.da_salvare(self.impronte, self.findings),
            "limits": [tr(x) for x in LIMITI],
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
        runs = [ToolRun(r["name"], ToolState(r["state"]), _dettaglio_salvato(data, r), [], float(r.get("duration_s", 0)),
                        r.get("version"), count=int(r.get("findings", 0))) for r in data.get("tools", [])]
        b = data.get("baseline")
        diff = BaselineDiff(b["source"], b.get("new", 0), b.get("existing", 0),
                            list(b.get("resolved_findings", [])), int(b.get("returned") or 0)) if b else None
        summary = data.get("summary") or {}
        return cls(root, data.get("started", ""), ctx, Config(), runs,
                   [Finding.from_dict(f) for f in data["findings"]], _punteggi_salvati(data["scores"]), diff,
                   reviews_applied=int(summary.get("reviews_applied", 0)), source=SourceCache(ctx),
                   platform=data.get("platform", ""), warnings=_avvisi_salvati(data, "warnings"), saved=data,
                   changed=data.get("changed"), impronte=dict(data.get("impronte") or {}), sla=data.get("sla"),
                   in_scadenza=list(data.get("in_scadenza") or []))


def _punteggi_salvati(s: dict) -> Scores:
    """I punteggi scritti in un report; quelli di una versione prima non dicono quanto vale il voto (stato None)."""
    voto, stato, non_guardati = campi(s)
    return Scores(int(voto) if voto is not None else None, int(s["quality"]), float(s.get("security_weight", 0)),
                  float(s.get("quality_weight", 0)), int(s.get("in_collaudi", 0)), stato, non_guardati)


def nella_lingua(testo, in_lingua: str | None = None) -> str:
    """Un avviso o una lacuna nella lingua in uso (o in `in_lingua`): un Testo (M_) ha le due lingue; una stringa
    semplice e' nella lingua della scansione: se e' un testo del catalogo si riscrive nell'altra (traduci)."""
    voluta = in_lingua or lingua()
    if isinstance(testo, Testo):
        return testo.en if voluta == "en" else str(testo)
    return traduci(str(testo), voluta)


# i limiti dell'analisi, scritti in ogni report
LIMITI = (N_("L'analisi statica non trova errori di logica (es. ordini rifiutati, calcoli sbagliati): servono test "
             "che eseguono il programma."),
          N_("Il punteggio e' indicativo e dipende dagli strumenti effettivamente eseguiti."))


def _salvati(dati: dict, chiave: str, scritto):
    """Un testo di un report salvato (limits, formula) nella lingua in uso: da `by_language` (report dalla 1.1.6),
    altrimenti quello scritto, riscritto dal catalogo se e' nell'altra lingua."""
    per_lingua = (dati.get("by_language") or {}).get(lingua()) if isinstance(dati.get("by_language"), dict) else None
    if isinstance(per_lingua, dict) and per_lingua.get(chiave):
        return per_lingua[chiave]
    if isinstance(scritto, list):
        return [traduci(str(x)) for x in scritto]
    return traduci(scritto) if isinstance(scritto, str) else scritto


def _dettaglio_salvato(dati: dict, run: dict) -> str:
    """Il dettaglio di uno strumento di un report salvato, nella lingua in uso (come _salvati)."""
    per_lingua = (dati.get("by_language") or {}).get(lingua()) if isinstance(dati.get("by_language"), dict) else None
    voci = per_lingua.get("tools") if isinstance(per_lingua, dict) else None
    if isinstance(voci, dict) and isinstance(voci.get(run.get("name")), str):
        return voci[run["name"]]
    return traduci(str(run.get("detail") or ""))


def _avvisi_salvati(dati: dict, chiave: str) -> list[str]:
    """`coverage_gaps` o `warnings` di un report salvato nella lingua in uso: da `by_language` se c'e' (report dalla
    1.1.2 con avvisi nelle due lingue), altrimenti come sono stati scritti (in inglese le frasi fisse dal catalogo)."""
    per_lingua = (dati.get("by_language") or {}).get(lingua()) if isinstance(dati.get("by_language"), dict) else None
    voci = per_lingua.get(chiave) if isinstance(per_lingua, dict) else None
    if isinstance(voci, list):
        return [str(v) for v in voci]
    return [nella_lingua(str(v)) for v in dati.get(chiave) or []]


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
    """Un risultato dentro una cartella esclusa (node_modules, build, release, [scan].exclude...) o in un file che TCV
    stesso scrive nel progetto (lo storico, i verdetti...): alcuni strumenti (gitleaks, trivy su una cartella) guardano
    tutti i file e non sanno delle esclusioni di TCV."""
    if not path:
        return False
    from tcv.context import DEFAULT_EXCLUDED_DIRS, _excluded, di_stato
    norm = path.replace("\\", "/")
    parti = norm.split("/")
    return any(p in DEFAULT_EXCLUDED_DIRS for p in parti[:-1]) or di_stato(norm) or _excluded(norm, exclude)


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
    cfg = _esclusioni_della_visita(cfg, ctx)
    baseline_data = _limita_ai_cambiati(ctx, root, changed, staged, files, baseline_data)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    tools = select_tools(only, skip)
    cfg.semplifica_attiva = SEMPLIFICA not in cfg.disable and any(t.name == SEMPLIFICA for t in tools)
    warnings = _avvisi_config(cfg, richieste) + _avvisi_collegamenti(ctx)
    result_cache = _apri_cache(ctx, cfg, warnings)
    esterni = _vista_esterni(ctx)
    runs = _esegui_strumenti(tools, ctx, esterni, cfg, result_cache, progress, jobs)
    lacune = _chiesti_e_non_eseguiti(tools, runs, ctx, esterni, cfg) + lacune_dei_file(ctx)

    src = SourceCache(ctx)
    findings = [f for r in runs for f in r.findings if not fuori_analisi(f.path, cfg.exclude)]
    findings = triage(findings, ctx, cfg)
    from tcv import scadenze
    in_scadenza: list[dict] = scadenze.soppressioni_vicine(cfg)
    rif_commenti = _commenti_ignore(findings, src, root, cfg, rif_fidato, in_scadenza, warnings)
    from tcv import catch_vuoti  # dopo i commenti tcv: ignore, che valgono per ogni catch
    findings = catch_vuoti.rifinisci(findings, ctx)
    findings = _rifinisci(findings, ctx, cfg, src, warnings)
    verdetti = _verdetti(root, cfg, rif_commenti, warnings)
    in_scadenza += scadenze.verdetti_vicini(verdetti)
    applied = apply_reviews(findings, verdetti, root)
    from tcv.precisione import applica_condivisi, calcola_fiducia, gravita_finale
    applica_condivisi(findings, src, root.resolve().name)
    calcola_fiducia(findings)
    gravita_finale(findings, cfg.severita)
    _spiega_percorsi(findings)
    diff, impronte, oggi = _eta_e_confronto(findings, root, runs, ctx, started, baseline_data, baseline_path)
    giorni_sla = cfg.sla_giorni if cfg.sla_attivo else None
    eta.assegna_sla(findings, giorni_sla)
    punteggi = compute(findings, valuta(ctx, esterni, cfg, runs))
    info = {"base": ctx.changed_base, "files": len(ctx.scan_files)} if ctx.changed is not None else None
    return ScanResult(root, started, ctx, cfg, runs, by_priority(findings), punteggi, diff,
                      reviews_applied=applied, source=src, warnings=warnings,
                      cache_hits=result_cache.hits if result_cache else 0, changed=info, impronte=impronte,
                      sla=eta.riassunto_sla(findings, giorni_sla, oggi, cfg.sla_avvisa),
                      in_scadenza=scadenze.ordina(in_scadenza), lacune=lacune)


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


def _esclusioni_della_visita(cfg: Config, ctx: ProjectContext) -> Config:
    """Cio' che la visita del progetto ha saltato e' gia' fuori da ctx.files; qui finisce anche fra le esclusioni
    date agli strumenti esterni che visitano la cartella da soli (opengrep, mypy, vulture, bandit...):
    - i file che non si aprono (aperti in esclusiva da un altro programma, senza permesso), che altrimenti farebbero
      fallire tutto lo strumento per un solo file;
    - junction e link simbolici, che altrimenti seguirebbero fuori dal progetto o in giro senza fine.
    Una copia: la configurazione di chi chiama non cambia."""
    saltati = [rel for rel, _ in ctx.illeggibili] + [rel for rel, _ in ctx.collegamenti]
    nuovi = [rel for rel in dict.fromkeys(saltati) if rel not in cfg.exclude]
    if not nuovi:
        return cfg
    copia = copy.copy(cfg)
    copia.exclude = list(cfg.exclude) + nuovi
    return copia


def _vista_esterni(ctx: ProjectContext) -> ProjectContext:
    """Il progetto come lo ricevono gli strumenti esterni: senza i file con percorsi oltre i 260 caratteri quando
    Windows non li permette (non li aprirebbero, e alcuni fallirebbero per tutti gli altri file). Li leggono solo gli
    strumenti interni, e il report lo dice (lacune_dei_file)."""
    lunghi = set(ctx.lunghi) if ctx.lunghi and not letture.percorsi_lunghi_attivi() else set()
    return ctx.senza_file(lunghi)


def _esegui_strumenti(tools: list[Tool], ctx: ProjectContext, esterni: ProjectContext, cfg: Config, result_cache,
                      progress, jobs: int | None) -> list[ToolRun]:
    """Gli strumenti in parallelo, ognuno con la sua cartella temporanea; i risultati nell'ordine degli strumenti.
    Gli interni vedono `ctx`, gli esterni `esterni` (_vista_esterni). La cache salva e rimette anche i file che uno
    strumento non ha letto (_CacheConLacune)."""
    with tempfile.TemporaryDirectory(prefix="tcv-") as tmp:
        def job(tool: Tool) -> ToolRun:
            workdir = Path(tmp) / tool.name
            workdir.mkdir(exist_ok=True)
            cache = _CacheConLacune(result_cache, ctx, tool.name) if result_cache is not None else None
            run_ = tool.execute(ctx if tool.builtin else esterni, cfg, workdir, cache=cache)
            if progress:
                progress(tool.name, run_)
            return run_

        with ThreadPoolExecutor(max_workers=jobs or cfg.jobs or default_jobs()) as pool:
            return list(pool.map(job, tools))


_NON_LETTO = "tcv-non-letto"  # rule_id (con /tipo) delle voci che la cache usa per i file non letti


class _CacheConLacune:
    """La cache dei risultati vista da uno strumento: salva e rimette anche i file che lo strumento non ha letto
    (ProjectContext.non_letti), come voci speciali che non escono mai da qui. Senza, la seconda scansione presa dalla
    cache tacerebbe le lacune della prima. Tutto il resto va alla cache vera."""

    def __init__(self, cache, ctx: ProjectContext, strumento: str):
        self._cache, self._ctx, self._strumento = cache, ctx, strumento

    def __getattr__(self, nome):
        return getattr(self._cache, nome)

    def get(self, key):
        trovato = self._cache.get(key)
        if trovato is None:
            return None
        findings, detail = trovato
        veri = []
        for f in findings:
            if f.tool == self._strumento and f.rule_id.startswith(_NON_LETTO + "/") and f.path:
                self._ctx.segna_non_letto(self._strumento, f.path, f.rule_id.split("/", 1)[1],
                                          f.testo_messaggio() if f.message else "")
            else:
                veri.append(f)
        return veri, detail

    def put(self, key, findings, detail) -> None:
        lacune = [Finding(tool=self._strumento, rule_id=f"{_NON_LETTO}/{tipo}", message=dettaglio or "",
                          severity=Severity.INFO, category=Category.QUALITY, path=rel)
                  for rel, (tipo, dettaglio) in sorted(self._ctx.non_letti_di(self._strumento).items())]
        self._cache.put(key, list(findings) + lacune, detail)


# ---------------------------------------------------------------- lacune di copertura e avvisi della visita
ELENCO_MAX = 5  # file mostrati per lacuna, poi "e altri N"


def _elenco(voci: list) -> Testo:
    """I primi ELENCO_MAX elementi separati da virgole, poi "e altri N" (nelle due lingue)."""
    testo = unisci(", ", voci[:ELENCO_MAX])
    return testo + M_(" e altri {n}", n=len(voci) - ELENCO_MAX) if len(voci) > ELENCO_MAX else testo


def _corto(percorso: str) -> str:
    """Un percorso lunghissimo accorciato per l'elenco: la prima cartella e le ultime due parti."""
    parti = percorso.split("/")
    return percorso if len(percorso) <= 100 or len(parti) <= 3 else "/".join([parti[0], "...", *parti[-2:]])


def _voce(percorso: str, dettaglio) -> Testo | str:
    return M_("{file} ({dettaglio})", file=percorso, dettaglio=dettaglio) if dettaglio else percorso


def _avvisi_collegamenti(ctx: ProjectContext) -> list:
    """Junction e link simbolici saltati dalla visita (dove portano, solo se dentro il progetto: mai percorsi di
    altre cartelle in un report che si puo' condividere)."""
    if not ctx.collegamenti:
        return []
    radice = letture.destinazione(str(ctx.root)) or str(ctx.root)
    voci = []
    for rel, dove in ctx.collegamenti:
        if dove and letture.dentro(dove, radice):
            interno = os.path.relpath(dove, radice).replace("\\", "/")
            voci.append(M_("{file} (porta a {dove}, dentro il progetto)", file=rel, dove=interno))
        else:
            voci.append(M_("{file} (porta fuori dal progetto)", file=rel))
    return [M_("Collegamenti saltati, junction o link simbolici ({n}): {elenco}. I file a cui portano non sono stati "
               "analizzati, perche' sono fuori dal progetto o ne ripetono una parte. Se fanno parte del progetto, "
               "analizzare la loro cartella vera.", n=len(voci), elenco=_elenco(voci))]


def _chiesti_e_non_eseguiti(tools: list[Tool], runs: list[ToolRun], ctx: ProjectContext, esterni: ProjectContext,
                            cfg: Config) -> list:
    """Gli strumenti chiesti per nome (--only) o con le loro immagini (--immagini, [trivy] immagini) che non sono
    partiti per un motivo diverso da "non c'e' niente da controllare" (manca Docker, progetto non fidato, sistema
    non supportato, spento in .tcv.toml): senza questa riga il report direbbe 100/100 senza averli eseguiti."""
    chiesti = set(cfg.richiesti or ())
    if cfg.trivy_immagini and "trivy-immagini" not in cfg.disable:
        chiesti.add("trivy-immagini")
    per_nome = {t.name: t for t in tools}
    out = []
    for r in runs:
        tool = per_nome.get(r.name)
        if r.state is not ToolState.SKIPPED or r.name not in chiesti or tool is None:
            continue
        vista = ctx if tool.builtin else esterni  # la stessa che ha ricevuto lo strumento
        try:
            da_controllare = tool.applicable(vista)[0] and (vista.changed is None or tool.relevant(vista))
        except Exception:  # un adattatore difettoso non ferma il report: lo si considera da controllare
            da_controllare = True
        if da_controllare:
            out.append(M_("{nome}: chiesto ma non eseguito ({dettaglio})", nome=r.name,
                          dettaglio=due_lingue(r.detail)))
    return out


def lacune_dei_file(ctx: ProjectContext) -> list:
    """I file che la scansione non ha letto, una riga per causa, con l'elenco (troncato) e cosa fare."""
    out = []
    if ctx.illeggibili:
        out.append(M_("File esclusi dalla verifica perche' non si aprono ({n}): {elenco}. Nessuno strumento li ha "
                      "letti. Cosa fare: chiudere il programma che li tiene aperti (o dare il permesso di lettura) e "
                      "rilanciare la verifica.", n=len(ctx.illeggibili),
                      elenco=_elenco([_voce(rel, motivo) for rel, motivo in ctx.illeggibili])))
    if ctx.cartelle_non_lette:
        out.append(M_("Cartelle non lette ({n}): {elenco}. I file che contengono non sono stati controllati. Cosa "
                      "fare: dare il permesso di lettura e rilanciare la verifica.", n=len(ctx.cartelle_non_lette),
                      elenco=_elenco([_voce(rel, motivo) for rel, motivo in ctx.cartelle_non_lette])))
    if ctx.lunghi and not letture.percorsi_lunghi_attivi():  # (gli esterni non li hanno ricevuti: _vista_esterni)
        out.append(M_("File con un percorso di 260 caratteri o piu' ({n}): li hanno letti gli strumenti interni di "
                      "TCV, ma quelli esterni di solito no, perche' in Windows i percorsi lunghi sono spenti "
                      "(LongPathsEnabled = 0): {elenco}. Cosa fare: attivare i percorsi lunghi (da amministratore: "
                      "LongPathsEnabled = 1 in HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem, oppure il "
                      "criterio di gruppo \"Abilita percorsi lunghi Win32\") o spostare il progetto in una cartella "
                      "con un percorso piu' corto.", n=len(ctx.lunghi),
                      elenco=_elenco([_corto(f) for f in ctx.lunghi])))
    out += _lacune_degli_strumenti(ctx)
    return out


def _lacune_degli_strumenti(ctx: ProjectContext) -> list:
    """I file che uno strumento ha saltato (ProjectContext.segna_non_letto), raggruppati per causa."""
    from tcv.context import NON_LETTO_GRANDE, NON_LETTO_LETTURA, NON_LETTO_RIGHE, NON_LETTO_SINTASSI
    from tcv.tools.secrets import MAX_LINE
    per_tipo: dict[str, dict[str, tuple[set[str], object]]] = {}
    for strumento, voci in sorted(ctx.non_letti.items()):
        for rel, (tipo, dettaglio) in voci.items():
            nomi, gia = per_tipo.setdefault(tipo, {}).get(rel, (set(), ""))
            nomi.add(strumento)
            per_tipo[tipo][rel] = (nomi, gia or dettaglio)  # il dettaglio di chi lo sa (bandit non da' la riga)
    out = []
    for tipo, file in per_tipo.items():
        strumenti = ", ".join(sorted({s for nomi, _ in file.values() for s in nomi}))
        voci = [_voce(rel, dettaglio) for rel, (_, dettaglio) in sorted(file.items())]
        n, elenco = len(voci), _elenco(voci)
        if tipo == NON_LETTO_SINTASSI:
            out.append(M_("File Python non letti da {strumenti} ({n}): la sintassi non e' valida per Python "
                          "{versione}, quello con cui gira TCV (forse sono scritti per un Python piu' nuovo): "
                          "{elenco}. Cosa fare: far girare TCV con un Python almeno della versione usata dal progetto, "
                          "oppure correggere la sintassi; fino ad allora questi strumenti non controllano quei file.",
                          n=n, strumenti=strumenti, versione=letture.versione_python(), elenco=elenco))
        elif tipo == NON_LETTO_LETTURA:
            out.append(M_("File non letti da {strumenti} perche' non si aprono o non sono testo ({n}): {elenco}. Cosa "
                          "fare: controllare permessi e codifica, poi rilanciare la verifica.",
                          n=n, strumenti=strumenti, elenco=elenco))
        elif tipo == NON_LETTO_GRANDE:
            out.append(M_("{strumenti}: file oltre il limite di dimensione, non letti ({n}): {elenco}. Cosa fare: se "
                          "sono dati o codice generato, escluderli con [scan] exclude; altrimenti controllarli in "
                          "altro modo (per i segreti: gitleaks).", n=n, strumenti=strumenti, elenco=elenco))
        elif tipo == NON_LETTO_RIGHE:
            out.append(M_("{strumenti}: file con righe oltre {limite} caratteri, righe non lette perche' di solito "
                          "sono codice minimizzato o dati ({n}): {elenco}. Cosa fare: se sono dati o codice generato, "
                          "escluderli con [scan] exclude; se e' codice scritto a mano, andare a capo.",
                          n=n, strumenti=strumenti, limite=MAX_LINE, elenco=elenco))
        else:  # NON_LETTO_ALTRO e tipi futuri: il motivo e' accanto a ogni file
            out.append(M_("{strumenti}: file non letti ({n}): {elenco}. Cosa fare: guardare il motivo accanto a ogni "
                          "file e rilanciare la verifica.", n=n, strumenti=strumenti, elenco=elenco))
    return out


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
            warnings.append(tr_n(N_("progetto non fidato: {n} commento tcv: ignore non considerato (aggiunto o "
                                    "cambiato rispetto al ramo di destinazione)"),
                                 N_("progetto non fidato: {n} commenti tcv: ignore non considerati (aggiunti o "
                                    "cambiati rispetto al ramo di destinazione)"), n=ignorati))
        else:
            warnings.append(tr_n(N_("progetto non fidato: {n} commento tcv: ignore non considerato (nessun ramo di "
                                    "destinazione indicato: --config-base RIF)"),
                                 N_("progetto non fidato: {n} commenti tcv: ignore non considerati (nessun ramo di "
                                    "destinazione indicato: --config-base RIF)"), n=ignorati))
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
